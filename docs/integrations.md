# Integrations

[← Back to the README](../README.md) · [All guides](README.md)

Sending alerts to a SIEM or SOAR, a webhook, a JSONL file, or a chat channel.

## Alert export (SIEM / SOAR)

The in-app notifications are for a human at the keyboard; to feed a SIEM, log pipeline, or SOAR
playbook you want every alert as a structured record, delivered whether or not a browser is open.
That's what the Alert Export sidebar panel does. It's server-side (runs on the collector, not
the page), off by default, and streams one JSON object per alert to a webhook and/or a local
JSONL file:

- Webhook — an HTTP `POST` of the alert JSON to any endpoint. Point it at Splunk HEC, an
  Elastic/Logstash HTTP input, Microsoft Sentinel, or a SOAR webhook, and set a custom
  auth header (name + value; the value lives in your Keychain) — e.g. `Authorization: Splunk
  <token>` or `Authorization: ApiKey <key>`. Delivery runs on its own worker thread, so a slow or
  unreachable endpoint never stalls collection (records queue, with a bounded drop count if it backs up).
- JSONL file — appends each record as one line to `alerts.jsonl` (path configurable), the classic
  shape for a log shipper (Filebeat, Vector, Fluent Bit, the Splunk forwarder) to tail. Local — nothing
  leaves the Mac.

An alert is emitted the first time it crosses your chosen minimum severity, and again if it later
escalates (e.g. `medium → high` after a VirusTotal hit), tagged `event: "escalation"`. A startup
baseline means a restart doesn't replay the whole backlog. Each record carries the full picture:

```json
{"timestamp":"2026-07-03T22:55:01.123Z","event":"alert","source":"mac-scouter","host":"…",
 "alert":{"id":"proc:1234","type":"process","severity":"high","score":90,"label":"…",
          "reasons":[{"text":"…","mitre":"T1059","weight":30}],"techniques":["T1059"],
          "detail":{"pid":1234,"exe":"…","cmdline":"…","raddr":"…","hashes":{…}},
          "triage":{"status":"open"},"incident":"<id|null>","recommended_response":{…}}}
```

Configure it in the Alert Export panel: enable, minimum severity, webhook URL + auth header, and the
JSONL toggle/path, then Send test to fire a synthetic record through both channels. Settings persist
to `export-settings.json` (the auth value is Keychain-only, never in the file); live counters show
emitted / delivered / failed / queued. Webhook traffic is the one place alert content leaves the host —
the JSONL file keeps it local.

## Chat alerts (Slack, Teams, Discord, Google Chat, Mattermost)

Scouter can post alerts to **Slack, Microsoft Teams, Discord, Google Chat and Mattermost**, in each
one's native format: Slack blocks, a Teams MessageCard, a Discord embed, plain text for Chat and
Mattermost. Configure it under **Notifications** in the sidebar. (A raw JSON POST to a Slack webhook is
simply rejected, so the native formatting is what gets a readable alert into a channel at all.)

The discipline matters more than the formatting, because a channel people mute is worse than no
channel (it looks like coverage):

- **A severity floor**, default `high`.
- **Dedup** — the same alert never pings twice within the hour.
- **Coalescing** — a burst inside a 20-second window becomes one digest, not thirty cards.
- **Closed and suppressed alerts are never sent.**
- Delivery runs on its own thread, so a slow or unreachable webhook never stalls collection.

The webhook URL is the credential — it is all anyone needs to post into that channel — so it goes into
the Keychain (or a `0600` file), never into the settings file and never back to the browser. `https`
is required. Each target has its own **Send test** button.

---

[← Back to the README](../README.md) · [All guides](README.md)
