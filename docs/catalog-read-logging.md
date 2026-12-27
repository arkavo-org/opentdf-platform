# What the log keeps about people reading catalogs

By default the platform writes one audit line for every decision and every key
request, with the account and what it asked for. For catalogs that adds up to a
list of which creators each person looks at. `logger.catalog_reads` replaces
those lines by hourly counts. Requests for recordings are always logged in full.

## Settings

All are off by default. A mistake in them stops startup.

```yaml
logger:
  catalog_reads:
    count: true
    clients: ["client:catalog-node"]
    log_refusals: false
    omit_entitlements_for: ["client:arks-media"]
```

| Field | Meaning |
| --- | --- |
| `count` | Count catalog reads instead of logging them. Needs `clients`. |
| `clients` | The catalog servers, exactly as `caller` names them in the decision audit events. A name that doesn't match is not an error: its reads are logged in full. |
| `log_refusals` | **Affects privacy.** Writes refused catalog reads in full again, with the account and the catalog. Meant for the length of an investigation. Needs `count`. |
| `omit_entitlements_for` | Callers whose permitted decisions are logged without the list of what the person holds. The line keeps the account, the resource, the time and the result; a refusal keeps everything. Works without `count`. |

They are read at startup. A change needs a restart.

## Which requests are counted

**Decisions** (`GetDecision`, `GetDecisionMultiResource`, `GetDecisionBulk`): the
caller is one of `clients` and the action is `read`. The resource is not looked
at, so a creator's read of their own catalog and an operator's probe through the
same client are counted too. In a bulk request every question must qualify.

**Key requests** (`Rewrap`): every policy in the request must be a catalog's, and
every key wrapped with ML-KEM. A catalog's policy has

- a `uuid` and a `body` and no other top-level member,
- an empty or absent `dissem`,
- at least one attribute that says who may see the content: `campaign`,
  `campaign-tier`, `creator`, `purchase` or `official`,
- and no other attribute except `content-category`.

Everything else is logged in full, the whole request with it: a policy with any
further member (recordings have several), an unknown attribute, a policy that
can't be read, a key wrapped any other way (so also catalogs sealed before
ML-KEM), and a request that names content that was taken down.

**A publisher must not seal a recording with a policy of only `uuid` and
`body`:** its key requests would be counted as a catalog's.

## What is written

For a counted request:

- no audit event, whether it was allowed, refused, failed or cancelled;
- other lines only from WARN up, and only their level and message, without
  attributes, error text, request ID or account. This holds at every log level.

Until a key request's policies are read, its lines carry no account and those
below INFO are dropped, also when it turns out to be for a recording.

At the end of every clock hour, the same moment for everyone, the sums are
written as `catalog reads` lines:

```json
{"level":"AUDIT","msg":"catalog reads","kind":"key","result":"allowed","count":41,"creator":"https://arkavo.net/attr/official/value/…"}
```

| Field | Values |
| --- | --- |
| `kind` | `catalog`: a catalog server's question. `key`: a person's request for catalog keys, counted once per creator and result. |
| `result` | `allowed`, `refused` or `error` |
| `reason` | A fixed word, on refused decisions that have one |
| `creator` | The attribute value that stands for the creator |
| `count` | Reads in that hour |

- A line never names an account, and there is no count per account.
- `creator` appears only when at least 5 different accounts are behind that
  line. Smaller numbers are added to a line without `creator`.
- To tell accounts apart, up to 5 are held in memory for each line until the hour
  ends. They are never written.
- After 10,000 different lines in an hour, new creators are counted without
  `creator`.
- A normal stop writes what was counted so far. A crash loses at most an hour.

## What is not covered

- **A person's own decision question.** `GetDecision` called with a person's token,
  not through a catalog server, is logged in full whatever it asks about.
- **Sign-in.** A request refused before it is read is logged as such. The line
  may name the caller, never a catalog: that isn't known yet.
- **Other logs.** A proxy, the catalog server and a database keep their own.
- **Lines already written.** They stay until the log is deleted by age.

## Consequences for operators

- Whether one person was allowed or refused a catalog can't be looked up
  afterwards. To investigate a report, set `log_refusals: true`, restart, let the
  person try again, then set it back and restart.
- A moderator's opening of a catalog can't be attributed either.
- `DEBUG` shows nothing about a counted request.

## Rollback

Set `count: false` and restart: every read from then on is logged with its
account again, as before. Going back to a version without this setting does the
same, and that version ignores the setting. Neither brings back lines that were
not written.
