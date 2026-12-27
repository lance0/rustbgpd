#!/usr/bin/env bash
# Keep dependency downloads, generated stubs and binaries outside the checkout.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
proto=$(realpath "$src/../../../proto")
mkdir "${1:?pass a new build directory}"
cd "$1"
mkdir bin gen classes
cp "$src"/{mix.ts,mix.go,package.json,pom.xml} .
npm install --no-audit --no-fund
go mod init comparison
go get google.golang.org/grpc@v1.86.0 google.golang.org/protobuf@v1.36.12
mvn -q dependency:copy-dependencies -DoutputDirectory="$PWD/lib"
PATH="$PWD/node_modules/.bin:$PATH" protoc -I "$proto" \
    --go_out=paths=source_relative:gen --go-grpc_out=paths=source_relative:gen \
    --es_out=gen --es_opt=target=ts --java_out=gen --grpc-java_out=gen \
    --cpp_out=gen --grpc_out=gen --plugin=protoc-gen-grpc="$(command -v grpc_cpp_plugin)" \
    "$proto/rustbgpd.proto"
# Keep C++ translation units out of the generated Go package.
mv gen/*.cc .
go build -o bin/go mix.go
javac -cp 'lib/*' -d classes gen/com/rustbgpd/v1/*.java "$src/JavaMix.java"
c++ -std=c++17 -Igen "$src/mix.cpp" rustbgpd*.cc -o bin/cpp $(pkg-config --cflags --libs grpc++ protobuf)
cat > bin/ts <<'EOF'
#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
exec node_modules/.bin/tsx mix.ts
EOF
cat > bin/java <<'EOF'
#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
exec java -cp 'classes:lib/*' JavaMix
EOF
chmod +x bin/ts bin/java
