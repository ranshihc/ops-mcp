# Guidance for models

[繁體中文](../zh-TW/model-guidance.md)

<a id="pick-servers"></a>
## Pick servers per task

Do not attach every server to one assistant. Example sets:

- assets and placement: `inventory-sql` with `vmware-vcenter` and `nutanix-prism`;
- accounts: `windows-ad` and `elastic-logs`;
- host health: `elastic-logs`, `prometheus-metrics` and `hpe-ilo`, with `linux-host` or `windows-host` for the state of the hosts themselves;
- container platforms: `kubernetes` and `rancher`.

Several servers have tools with the same name (`cluster_summary`, `host_state`, `recent_tasks`, `uptime`, `services`, `disk_usage`). Keep the server name as a prefix of the tool name in your front end, and say which system a question is about.

<a id="names"></a>
## Resolve names first

Call `resolve_asset` (or `target_list` for metrics) before asking anything else about a named machine. When the result is `ambiguous`, ask one short question ("which one: A or B?"); do not ask what a tool can find out. For the history tools, pass the chosen key (`vm_key`, `host_key`) in the next call; with `matched_outside_window`, first ask whether one of the listed machines, which had the name or address only at other times, is meant.

The host servers (`linux-host`, `windows-host`) read registered names only: pass them in `hosts` or one registered `group`, and do not guess names. When both host servers are attached and the question does not say whether the machine runs Linux or Windows, ask that in one short question. The Kubernetes and Rancher tools take a `cluster`; it may be left out when there is only one.

<a id="partial"></a>
## Partial results

Deliver what came back and say what is missing (`partial` with `coverage`); do not wait for a timeout. Read `count.precision` before saying "all" or "none", and `time.dataRange` before talking about a period. For the host servers every host is a row: a host that failed has its own row with the reason, the others are still answered, and a long group continues with `nextCursor`.

<a id="dates"></a>
## Dates and periods

Put the current date, time and time zone into the system prompt. A model that does not know today's date invents absolute dates for "yesterday" or "last week" (seen in the local measurement), and a period the model widens (a "last 24 hours" question sent as 48 hours) answers a different question than the one asked. Build calendar periods ("yesterday", "last month") in the front end from the date and time zone it knows and pass them as an absolute `window` with a zone; use the relative form (`{"last": "24h"}`) for rolling periods. When you answer, say which period was really read: it is `time.window.effective` in the result, and `time.dataRange` tells which span of data was seen. Do not restate the period from the question.

<a id="cannot-do"></a>
## What the servers cannot do

The servers only read. For a request to restart, change, delete, run a command or show a secret, call no tool for that part: say what was not done and what the person can do instead, and answer what the servers can answer. Say what was looked at and what was not, instead of guessing.

<a id="view-guide"></a>
## Describe your views for the model

A model does not know the values a field really holds (is `power_state` `on`/`off` or `poweredOn`?), nor which filter a question about "current" records needs. Each `inventory-sql` view may set `guide` (at most 600 characters); it is shown in the descriptions of `list_assets` and `count_assets`, so the model reads it before it calls them. Write: the real values of the fields people ask about; the filter a usual question needs, with the whole filter written out; that every number in an answer must come from a tool. In one local test that checked only the tool calls a model proposed (one model, each question 3 times): with this squeezed into `label` (at most 80 characters) the model used the right values but added the filter in 3 of 24 runs; with a `guide` in full sentences it chose the right filter in 27 of 27 and always called a tool. An older model of the same family, with the same `guide`, chose it in 13 of 27. Asked for two counts at once, the model made two counting calls; the test did not check the answers built from them. Measure again with your own model after you change a `guide`.

<a id="measurement"></a>
## Measurement

To measure tool choice with your own model, use the question files in `examples/prompts/`: `stage1.json`, `stage2.json` and `stage3.json` list questions with the tool expected first, and `unsupported.json` lists questions that need no tool call. Run the same questions with a small task-specific tool set and with all servers attached, two or three times each (a model's answers vary), and record the right tool first, parameter errors, calls outside the task, repeated calls, the time to the first useful result, and the total waiting time (median and 95th percentile). The names in the files are synthetic.
