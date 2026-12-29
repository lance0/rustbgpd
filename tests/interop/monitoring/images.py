"""Images used by the live monitoring lab and its rule replay."""

PROMETHEUS = (
    "prom/prometheus:v3.17.0@"
    "sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
)
GRAFANA = (
    "grafana/grafana:13.4.1@"
    "sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7"
)
FRR = "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"
BIRD = "bird:v2.20.1-m104"
UBUNTU = "ubuntu:26.04"
IMAGES = (PROMETHEUS, GRAFANA, FRR, BIRD, UBUNTU)
