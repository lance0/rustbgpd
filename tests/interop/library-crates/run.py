#!/usr/bin/env python3
"""Run the published examples as an external consumer on the workspace MSRV."""

import itertools
import os
import re
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CRATES = ('wire', 'fsm', 'rpki')


def manifest(directory):
    return tomllib.loads((directory / 'Cargo.toml').read_text())


def unpack(work, target):
    names = [f'rustbgpd-{crate}' for crate in CRATES]
    packages = [arg for name in names for arg in ('-p', name)]
    subprocess.run(['cargo', 'package', '--locked', '--allow-dirty', '--no-verify',
                    '--target-dir', target, *packages], cwd=ROOT, check=True)
    for crate, name in zip(CRATES, names, strict=True):
        version = manifest(ROOT / 'crates' / crate)['package']['version']
        folder = f'{name}-{version}'
        with tarfile.open(target / 'package' / f'{folder}.crate') as archive:
            archive.extractall(work, filter='data')
        (work / folder).rename(work / crate)


def blocks(path):
    # Unpacking the list at each call makes new or missing examples fail the run.
    return re.findall(r'^```rust\n(.*?)^```$', path.read_text(), re.M | re.S)


def consumer(work):
    decode, classify, encode, codec, negotiate = blocks(work / 'wire/README.md')
    origin, errors = blocks(work / 'rpki/README.md')
    if blocks(work / 'fsm/README.md'):
        raise ValueError('add the new FSM snippet to the consumer')
    imports, handle, opened, session, validate = blocks(ROOT / 'docs/reference/embedding.md')
    # Include each packaged program in its own module, preserving main and its assertions.
    for crate, example, call in [
        ('wire', 'decode_update', 'main().unwrap()'),
        ('wire', 'tokio_codec', 'main().unwrap()'),
        ('fsm', 'establish', 'main()'),
        ('rpki', 'origin_validation', 'main()'),
    ]:
        if example == 'tokio_codec':
            yield '#[cfg(feature = "tokio-codec")]'
        yield f'mod {example} {{ include!("{crate}/examples/{example}.rs");'
        yield f'#[test] fn run() {{ {call}; }}'
        if example == 'decode_update':
            yield 'pub fn capture() -> Vec<u8> { CAPTURED_UPDATE.to_vec() }'
        yield '}'

    for name, source, exercise in [
        ('wire_decode', decode, 'handle(decode_update::capture()).unwrap();'),
        ('wire_classify', classify,
         'let mut bytes = bytes::Bytes::from(decode_update::capture());\n'
         'let rustbgpd_wire::Message::Update(update) = '
         'rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap() '
         'else { panic!("capture is not a BGP UPDATE") };\n'
         'assert!(bytes.is_empty());\n'
         'assert_eq!(classify_update(&update, false), None);'),
        ('wire_encode', encode, 'assert_eq!(bytes[18], 1);'),
        ('wire_negotiate', negotiate, 'negotiate(&Capability::RouteRefresh);'),
        ('origin', origin, ''),
        ('errors', errors, 'assert!(needs_more_bytes(&RtrDecodeError::Incomplete));'),
        ('imports', imports, ''),
        ('guide_decode', handle, 'handle(decode_update::capture()).unwrap();'),
        ('guide_encode', opened, 'assert_eq!(bytes[18], 1);'),
        ('guide_session', session, 'assert_eq!(start_session().unwrap().state(), SessionState::OpenSent);'),
        ('guide_origin', validate, ''),
    ]:
        if name == 'imports':
            yield '#[allow(unused_imports)]'
        yield f'#[test] fn {name}() {{\n{source}\n{exercise}\n}}'
    yield '#[cfg(feature = "tokio-codec")]'
    yield f'#[test] fn framing() {{\n{codec}\nmain().unwrap();\n}}'


def run(work):
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    unpack(work, target)
    msrv = manifest(ROOT)['workspace']['package']['rust-version']
    features = sorted(manifest(work / 'wire')['features'])
    framing = (work / 'wire/README.md').read_text().split('### Tokio framing', 1)[1]
    dependencies = framing.split('```toml\n', 1)[1].split('```', 1)[0]
    # Use the README's direct dependencies, not a hand-maintained superset.
    codec = tomllib.loads(dependencies)['dependencies']['tokio-util']
    with (work / 'Cargo.toml').open('w') as out:
        out.write(f'''[package]
name = "published-examples"
version = "0.0.0"
edition = "2024"
rust-version = "{msrv}"
[lib]
path = "consumer.rs"
[dependencies]
bytes = "1"
tokio-util = {{ version = "{codec['version']}", features = {codec['features']}, optional = true }}
''')
        for crate in CRATES:
            out.write(f'rustbgpd-{crate} = {{ path = "{crate}" }}\n')
        out.write('[patch.crates-io]\nrustbgpd-wire = { path = "wire" }\n[features]\n')
        for feature in features:
            extra = ', "dep:tokio-util"' if feature == 'tokio-codec' else ''
            out.write(f'{feature} = ["rustbgpd-wire/{feature}"{extra}]\n')
    (work / 'consumer.rs').write_text('\n'.join(consumer(work)))
    cargo = ['cargo', f'+{msrv}.0']
    subprocess.run([*cargo, 'generate-lockfile'], cwd=work, check=True)
    lock = tomllib.loads((work / 'Cargo.lock').read_text())
    for package in lock['package']:
        if package['name'].startswith('rustbgpd-') and 'source' in package:
            raise ValueError(f'not using the unpacked crate: {package}')
    matrix = [','.join(enabled) for size in range(len(features) + 1)
              for enabled in itertools.combinations(features, size)]
    print('feature cases:', *(flags or 'none' for flags in matrix), flush=True)
    for flags in matrix:
        print('Testing:', flags or 'none', flush=True)
        subprocess.run([*cargo, 'test', '--locked', '--lib', '--target-dir', target,
                        '--features', flags], cwd=work, check=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
