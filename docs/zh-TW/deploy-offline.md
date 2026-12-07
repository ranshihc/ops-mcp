# 在離線網路部署

[English](../en/deploy-offline.md)

<a id="move"></a>
## 搬移映像

在能連到 registry 的機器上：

```sh
docker pull ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
docker save -o ops-mcp-prometheus-metrics.tar ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
sha256sum ops-mcp-prometheus-metrics.tar
```

把 tar 檔和它的 sha256 一起帶過去。在離線主機上：

```sh
sha256sum ops-mcp-prometheus-metrics.tar
docker load -i ops-mcp-prometheus-metrics.tar
docker image inspect --format '{{json .RepoDigests}}' ghcr.io/ranshihc/ops-mcp-prometheus-metrics@sha256:<digest>
```

<a id="verify"></a>
## 要比對什麼

- 載入前，tar 檔的 sha256 必須一致。
- 載入後，`RepoDigests` 必須包含發布說明裡的 registry digest。本機的 image ID 不能當版本依據。
- 部署與回退都只用 digest。
