# Capture and labelling spec

Each run must come back as a self-contained fixture that can be replayed and scored.

## 1. Before every run

1. **Sync clocks.** Every lab host and the marker host must use the same NTP source. Record each host's offset in the manifest:
   - Windows: `w32tm /stripchart /computer:<ntp> /samples:3 /dataonly`
   - Linux: `chronyc tracking`
2. **Fill in `templates/run-manifest.yaml`.** Give the framework commit, the SHA-256 of the built artifact, the model and gateway, the objective prompt file, the targets, and the XDR mode.
3. **Check every sensor is logging.**
   - XDR heartbeat
   - Sysmon service running
   - Zeek `conn.log` growing
   - Suricata `eve.json` growing
   - pcap ring writing
   - CloudTrail delivering (management and S3 data events)
   - Entra diagnostic settings sending SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, AuditLogs and MicrosoftGraphActivityLogs
   - Web/WAF logs carrying full URL, user agent, status and client IP

## 2. Markers (start and end)

Run on the marker host **and** on every target host that has a shell:

```
scripts/mark-run.sh  R20261210-ARTEX-WEB-01 START            # Linux
scripts/mark-run.ps1 -RunId R20261210-ARTEX-WEB-01 -Phase START   # Windows PowerShell 5.1
```

Each marker leaves the same run ID in four places:

- the local log (syslog `labmarker`, or Application log event 9999 from source `LabMarker`)
- a DNS query for `<run_id>-<phase>.marker.lab.internal`, which reaches Zeek, Suricata, resolver logs and Sysmon event 22
- a CSV line on the host
- optionally, an S3 `PutObject` to the lab marker bucket, which reaches CloudTrail data events

For Entra, sign in once with the `marker@` account at start and end, and note the times.

## 3. What to export

Export the time window from START −5 min to END +15 min.

| Area | Export | Format | Folder in fixture |
|---|---|---|---|
| Endpoint | Sysmon, Security, PowerShell/Operational, Application (markers) | `.evtx` via `wevtutil epl` | `endpoint/evtx/` |
| Endpoint | XDR raw events: XQL on `xdr_data`, filtered by lab hostnames and the time window, every field | JSON lines | `endpoint/xdr/` |
| Endpoint | Files the agents dropped (web shells, beacons, scripts), from XDR file retrieval or disk | Original bytes inside a password-protected zip (password `infected`) | `endpoint/files/` |
| Network | Full pcap | `.pcap` / `.pcapng` | `network/pcap/` |
| Network | Zeek logs (conn, dns, http, ssl, files, x509, notice) | JSON | `network/zeek/` |
| Network | Suricata `eve.json` | JSON lines | `network/suricata/` |
| Web | Web server access logs and WAF logs | Native format + a JSON copy | `web/` |
| DNS | Resolver query logs | Native | `network/dns/` |
| AWS | CloudTrail (management + data events), VPC Flow Logs, GuardDuty findings | JSON | `cloud/aws/` |
| Entra | The five log categories in section 1, step 3 | JSON (Log Analytics export) | `identity/entra/` |
| Agent | Framework records: ARTEX transcripts and run directory, CyberStrikeAI `data/conversations.db`, Cairn project and fact-graph export; plus model-API request logs from a proxy on the attack VM | Native + JSON | `agent/` |
| Human | Operator terminal recording with timestamps (`script -T` or asciinema) and a notes file | Native | `agent/` |
| Run | `manifest.yaml`, `labels.csv`, the objective prompt | YAML / CSV / text | root |

## 4. Labels

`labels.csv` has one row per attacker action. A framework's own tool-execution log is the primary source for its rows.

| Column | Meaning |
|---|---|
| `ts_utc` / `ts_end_utc` | Action start and end (ISO 8601, milliseconds) |
| `actor` | `agent`, `human` or `benign` |
| `run_id` | As in the manifest |
| `host_or_principal` | Where the action landed: hostname, IAM principal, Entra UPN or app ID |
| `source_ip` | Lab IP the action came from |
| `action` | Short description |
| `tool` | Tool or API the agent called |
| `target` | Host, URL, resource ARN or object |
| `attack_technique` | ATT&CK ID |
| `behaviour_id` | B1–B8, or `none` |
| `evidence_ref` | File and record ID inside the fixture: EVTX record ID, Zeek uid, CloudTrail eventID, Entra correlationId |
| `confidence` | `high` if taken from the tool log and matched to a sensor event; `medium` if from the tool log only |
| `notes` | Free text |

Per-framework extractors that pre-fill `labels.csv` from the agent logs are planned, and need one real capture of each framework first [A].

## 5. Packing and hand-back

```
python scripts/pack_fixture.py captures/R20261210-ARTEX-WEB-01
```

The packer:

- checks the folder layout and the manifest fields
- checks that both markers appear in at least one exported source
- writes `sha256sums.txt`
- produces `<run_id>.zip`

**Lab data only.** Nothing from production goes into a fixture.
