# Guidance for models

[繁體中文](../zh-TW/model-guidance.md)

<a id="pick-servers"></a>
## Pick servers per task

Do not attach every server to one assistant. Example sets:

- assets and placement: `inventory-sql` with the virtualization servers;
- accounts: the directory and log servers;
- host health: logs, `prometheus-metrics` and the hardware server;
- container platforms: the Kubernetes and Rancher servers.

<a id="names"></a>
## Resolve names first

Call `resolve_asset` (or `target_list` for metrics) before asking anything else about a named machine. When the result is `ambiguous`, ask one short question ("which one: A or B?"); do not ask what a tool can find out. For the history tools, pass the chosen key (`vm_key`, `host_key`) in the next call; with `matched_outside_window`, first ask whether one of the listed machines, which had the name or address only at other times, is meant.

<a id="partial"></a>
## Partial results

Deliver what came back and say what is missing (`partial` with `coverage`); do not wait for a timeout. Read `count.precision` before saying "all" or "none", and `time.dataRange` before talking about a period.

<a id="measurement"></a>
## Measurement

Stage 4 will measure tool choice with a local model: the same questions with a small task-specific tool set and with all servers, recording the right-tool rate, parameter errors, repeated calls and waiting time.
