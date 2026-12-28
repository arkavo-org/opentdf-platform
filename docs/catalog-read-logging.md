# What the log keeps about people reading catalogs

By default the platform writes one audit line for every decision and every key
request, with the account and what it asked for. For catalogs that adds up to a
list of which creators each person looks at. `logger.catalog_reads` replaces
those lines by hourly counts. Requests for recordings are always logged in full.

## Settings

All are off by default. The platform writes the settings it uses at startup, as a
`catalog read logging` line: check it after every change. A setting that is
missing its counterpart stops startup. A misspelled name does not: it is ignored,
and the line shows it.

```yaml
logger:
  catalog_reads:
    count: true
    clients: ["client:catalog-node"]
    log_refusals: false
```

| Field | Meaning |
| --- | --- |
| `count` | Count catalog reads instead of logging them. Needs `clients`, and the `authorization`, `entityresolution` and `kas` services in one process: `mode: all`, or `core`, `entityresolution` and `kas` together, with none of the three services excluded. Otherwise the platform does not start, because the other process would log the read in full. |
| `clients` | The catalog servers, exactly as `caller` names them in the decision audit events. A name that doesn't match is not an error: its reads are logged in full. Needs `count`. |
| `log_refusals` | **Affects privacy.** Writes refused catalog reads in full again, with the account and the catalog. When a request is partly refused, its refusals are written in full; what was permitted is not listed, only counted. Meant for the length of an investigation. Needs `count`. |

They are read at startup. A change needs a restart. `omit_entitlements_for` of
earlier versions is ignored, and one line at startup says so.

## What a decision line says

No decision line, permitted or refused, whoever asked, lists what the person holds.

- **Version 2** lines name the account a verified token named, or
  `unverified:<entity ID>`, or a registered resource by its FQN; the resource
  with its attributes, the result and how each rule came out. A refusal names the attribute values that were missing. When
  only some rules failed, the others show what the person met.
- **Version 1** lines name the entity chain and its entities by their IDs, the
  attributes asked about and the result.
- When a creator's publishing is withheld, the line says why, not which grants or
  how many.
- `device rules dropped grants` says why, not which grants or how many.

**Do not run production at `DEBUG` or `TRACE`:** those levels still write
what people hold to the log.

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
- no other attribute except `content-category`,
- and no attribute value longer than 256 characters.

Everything else is logged in full, the whole request with it: a policy with any
further member (recordings have several), an unknown attribute, a policy that
can't be read, and a key wrapped any other way (so also catalogs sealed before
ML-KEM).

A catalog's envelope or entry that was taken down is counted as `refused` with the
reason `taken down`. The other entries in the same request are counted as usual.
If the request fails before takedowns are checked, it is counted as an `error`. A
recording that was taken down is logged in full, because its policy has further
members.

**A publisher must not seal a recording with a policy of only `uuid` and
`body`:** its key requests would be counted as a catalog's.

**Before a new kind of audience attribute is used in a catalog, add it to the
platform's list and install that version first.** Until then, every request
containing it is logged with the account.

## What is written

For a counted request:

- no audit event, whether it was allowed, refused, failed or cancelled;
- for a key request that was invalid, or that a rewrap check stopped, one
  `catalog key request failed` line with the account and a fixed reason. It does
  not say what was asked for, and has no request ID. One invalid key is enough,
  also when the others in the request were released;
- other lines only from WARN up, and only their level and message, without
  attributes, error text, request ID or account. This holds at every log level;
- after a panic, one fixed message instead of the panic's text and stack. The
  caller gets an internal error.

Until a key request's policies are read, its lines carry no account and those
below INFO are dropped, also when it turns out to be for a recording. A panic
before that is written as for a counted request.

At the end of every clock hour, the same moment for everyone, the sums are
written as `catalog reads` lines:

```json
{"level":"AUDIT","msg":"catalog reads","kind":"key","result":"allowed","count":41,"creator":"https://arkavo.net/attr/official/value/…"}
```

| Field | Values |
| --- | --- |
| `kind` | `catalog`: a catalog server's question. `key`: a person's request for catalog keys, counted once per creator and result, and once for everything in it that failed. |
| `result` | `allowed`, `refused` or `error` |
| `reason` | A fixed word, on refused reads that have one |
| `creator` | The attribute value that stands for the creator |
| `count` | Requests in that hour, not openings (see below) |

- For `key`, one opening of a catalog can be several requests. The Arkavo app asks
  for the envelope in one and for the entries in groups of up to 8, so a first
  opening of a catalog with 200 entries counts 26. Later openings ask only for
  what changed or was refused before.
- A line never names an account, and there is no count per account.
- `creator` appears only when at least 5 different accounts are behind that
  line. Smaller numbers are added to a line without `creator`. Several sign-ins of
  one account are one account; a token that names no account counts by its subject.
- An `error` never has a `creator`.
- To tell accounts apart, the hashes of up to 5 are held in memory for each line
  until the hour ends. They are never written.
- After 2,500 different creators in an hour for one `kind` and `result`, new ones
  are counted without `creator`.
- The limit of 5 hides single readers from the log. It does not stop someone who
  can read the log and also controls 4 accounts: they can learn that one more
  account, not which, read a creator in that hour.
- A normal stop writes what was counted so far. A crash loses at most an hour.

## What is not covered

- **A person's own decision question.** `GetDecision` called with a person's token,
  not through a catalog server, is logged in full whatever it asks about.
- **Sign-in.** A request refused before it is read is logged as such. The line
  may name the caller, never a catalog: that isn't known yet. At `DEBUG`, `allowed
  by policy` shows the username when an access policy grants by username.
- **Version 1 entity resolvers.** Their lines are written as before and may name
  the person, never the catalog. The version 2 resolvers' lines are covered.
- **Traces.** With tracing on, the status of a failed call may carry an error text
  that names an attribute, never an account.
- **Other logs.** A proxy, the catalog server and a database keep their own.
- **Lines already written.** They stay until the log is deleted by age.

## Consequences for operators

- With all settings off, these things still differ from earlier versions:
  - decision lines say less, as described above;
  - the line `no DPoP key provided` is written at `DEBUG`;
  - the `catalog read logging` line is written at startup;
  - the lines of the version 2 entity resolvers (Keycloak, multi-strategy and
    claims) carry `request-id` and `actor-id`, so the account is now on lines that
    did not have it.
- Whether one person was allowed or refused a catalog can't be looked up
  afterwards. To investigate a report, set `log_refusals: true`, restart, let the
  person try again, then set it back and restart.
- A moderator's opening of a catalog can't be attributed either.
- `DEBUG` shows nothing about a counted request.

## Rollback

Remove `count`, `clients` and `log_refusals`, and restart: every read from then on
is logged with its account again, as before. Going back to a version without this setting does the
same, and that version ignores the setting. Neither brings back lines that were
not written.
