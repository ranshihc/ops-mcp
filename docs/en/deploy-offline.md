# Deploy in an offline network

[繁體中文](../zh-TW/deploy-offline.md)

<a id="move"></a>
## Move an image

On a machine with access to the registry:

```sh
docker pull ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
docker save -o ops-mcp-prometheus-metrics.tar ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
sha256sum ops-mcp-prometheus-metrics.tar
```

Carry the tar file and its sha256 across. On the offline host:

```sh
sha256sum ops-mcp-prometheus-metrics.tar
docker load -i ops-mcp-prometheus-metrics.tar
docker image inspect --format '{{json .RepoDigests}}' ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
```

<a id="verify"></a>
## What to compare

- The tar file's sha256 must match before loading.
- After loading, `RepoDigests` must contain the registry digest from the release notes. The local image ID is not a version reference.
- Deploy and roll back by digest only.
