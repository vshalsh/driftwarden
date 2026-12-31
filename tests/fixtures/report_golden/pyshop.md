# DriftWarden report: pyshop

| | |
|---|---|
| Repository | pyshop |
| Commit | `c80cc5a0effcd4597b75533195e1bbde44020a32` |
| Mode | offline |
| Scanned at | 2026-10-29T00:00:00Z |
| Drift score | 75.0% |
| Exit code | 3 |

## Summary

| Violated | Drifting | Holding | Unknown | Could not verify | Undocumented | Drafts |
|---:|---:|---:|---:|---:|---:|---:|
| 3 | 0 | 1 | 1 | 4 | 3 | 3 |

7 decision(s), 6 judged; 6 claim(s), 6 judged. The drift score is the share of decided claims (holding, drifting, violated) that are not holding.

## Violated (3)

- **ADR-0001.c1** (ADR-0001: PostgreSQL is the only datastore)
  - Rule: `only(datastore) = [PostgreSQL]`
  - ADR: [docs/adr/0001-postgresql-only.md\#L13](docs/adr/0001-postgresql-only.md#L13) @ `c80cc5a`: PostgreSQL is the only datastore.
  - Why: other datastore mongodb used (e1, e2)
  - Since: first violated at commit `c80cc5a` (2026-01-01): fixture; violated since the first commit
  - Evidence:
    - `requirements.txt:2` @ `c80cc5a` declares pymongo ==4.6.1: `pymongo==4.6.1`
    - `src/shop/legacy/catalog.py:3` @ `c80cc5a` imports pymongo: `from pymongo import MongoClient`
- **ADR-0002.c1** (ADR-0002: Cloud SDKs live in adapters)
  - Rule: `boundary [cloud SDK] allowed_in [adapters/]`
  - ADR: [docs/adr/0002-cloud-sdk-in-adapters.md\#L13](docs/adr/0002-cloud-sdk-in-adapters.md#L13) @ `c80cc5a`: No cloud SDK outside adapters/.
  - Why: aws-sdk imported outside the allowed paths (e1)
  - Since: first violated at commit `c80cc5a` (2026-01-01): fixture; violated since the first commit
  - Evidence:
    - `src/shop/reports.py:5` @ `c80cc5a` imports boto3: `import boto3 # TODO: move behind the storage adapter`
- **ADR-0005.c1** (ADR-0005: Message broker)
  - Rule: `require [RabbitMQ]`
  - ADR: [docs/adr/0005-message-broker.md\#L13](docs/adr/0005-message-broker.md#L13) @ `c80cc5a`: We will use RabbitMQ as the message broker.
  - Why: required technology not found; queue kafka used instead
  - Since: first violated at commit `c80cc5a` (2026-01-01): fixture; violated since the first commit
  - Evidence:
    - `requirements.txt:6` @ `c80cc5a` declares kafka-python ==2.0.2: `kafka-python==2.0.2`
    - `src/shop/events.py:1` @ `c80cc5a` imports kafka: `from kafka import KafkaProducer`

## Drifting (0)

None.

## Could not verify (4)

These items failed a deterministic verifier. They are not findings and are never shown as violations.

- **decision ADR-0006** \[G1\]
  - ADR: [docs/adr/0006-no-celery.md\#L13](docs/adr/0006-no-celery.md#L13) @ `c80cc5a`
  - Reason: docs/adr/0006-no-celery.md:13-13@‍c80cc5a0effc: quote not found in cited range or anywhere in the file
- **verdict ADR-0003.c1** (proposed DRIFTING, not shown as a finding)
  - ADR: [docs/adr/0003-no-requests.md\#L13](docs/adr/0003-no-requests.md#L13) @ `c80cc5a`
  - Reason: e1: requirements.txt:5-5@‍c80cc5a0effc: quote not found in cited range or anywhere in the file
  - Reason: e2: tests/db\_check.py:3-3@‍c80cc5a0effc: quote not found in cited range or anywhere in the file
- **evidence ADR-0003.c1/e1** \[G2\]
  - ADR: [docs/adr/0003-no-requests.md\#L13](docs/adr/0003-no-requests.md#L13) @ `c80cc5a`
  - Cited (not verified): `requirements.txt:5` @ `c80cc5a`
  - Reason: requirements.txt:5-5@‍c80cc5a0effc: quote not found in cited range or anywhere in the file
- **evidence ADR-0003.c1/e2** \[G2\]
  - ADR: [docs/adr/0003-no-requests.md\#L13](docs/adr/0003-no-requests.md#L13) @ `c80cc5a`
  - Cited (not verified): `tests/db_check.py:3` @ `c80cc5a`
  - Reason: tests/db\_check.py:3-3@‍c80cc5a0effc: quote not found in cited range or anywhere in the file

## Undocumented decisions (3)

Technology choices in the code that no ADR covers.

**UD-cloud-sdk-aws-sdk**: Use Aws Sdk as cloud SDK (category cloud-sdk, introduced `c80cc5a`)

- Goes against **ADR-0002.c1** (ADR-0002: Cloud SDKs live in adapters), reported as VIOLATED. ADR: [docs/adr/0002-cloud-sdk-in-adapters.md\#L13](docs/adr/0002-cloud-sdk-in-adapters.md#L13) @ `c80cc5a`: No cloud SDK outside adapters/.
- `requirements.txt:3` @ `c80cc5a` declares boto3 ==1.34.0: `boto3==1.34.0`
- `src/shop/adapters/storage.py:1` @ `c80cc5a` imports boto3: `import boto3`
- `src/shop/reports.py:5` @ `c80cc5a` imports boto3: `import boto3 # TODO: move behind the storage adapter`

<details>
<summary>Draft ADR for UD-cloud-sdk-aws-sdk: suggested path docs/adr/0008-use-aws-sdk-for-cloud-sdk.md (shown only, not written)</summary>

````markdown
---
status: proposed (draft)
date: 2026-01-01
driftwarden-record: UD-cloud-sdk-aws-sdk
driftwarden-commit: c80cc5a0effcd4597b75533195e1bbde44020a32
---

# Use Aws sdk for cloud SDK

## Context and Problem Statement

The code at commit `c80cc5a0effc` uses Aws sdk as cloud SDK: 3 production occurrences in 3 files, cited below. No ADR in this repository records that decision. Aws sdk was introduced by commit `c80cc5a0effc` (2026-01-01).

**This choice goes against an existing decision:** `ADR-0002` (`Cloud SDKs live in adapters`), reported as VIOLATED. The ADR lines are quoted under "Decisions this choice goes against" below. Accepting this draft as it stands would leave decisions that contradict each other.

This draft was generated by DriftWarden from the repository history. Every commit and source line it cites was checked against the repository; the repository does not record why the choice was made, so the reasons are left as TODO items for the team to fill in before accepting it.

## Considered Options

* Aws sdk (in use)
* TODO: confirm which alternatives were considered.

## Decision Outcome

Chosen option: "Aws sdk", because TODO: confirm. The repository does not record the reasons.

TODO: confirm how this relates to `ADR-0002`: supersede or amend that decision, or remove Aws sdk from the code instead of accepting this draft.

### Consequences

* TODO: confirm the good and bad consequences of this choice.

## More Information

### Decisions this choice goes against

- [ADR-0002.c1] `docs/adr/0002-cloud-sdk-in-adapters.md` lines 13-13 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, decision `ADR-0002` (`Cloud SDKs live in adapters`), reported as VIOLATED:

```text
No cloud SDK outside adapters/.
```

### Introducing commits

- Commit `c80cc5a0effcd4597b75533195e1bbde44020a32`, 2026-01-01: `fixture`

### Where it was introduced

- [e1] `requirements.txt` lines 3-3 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
boto3==1.34.0
```

- [e2] `src/shop/adapters/storage.py` lines 1-1 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
import boto3
```

- [e3] `src/shop/reports.py` lines 5-5 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
import boto3  # TODO: move behind the storage adapter
```

### Where it is used at `c80cc5a0effc`

- [e1] `requirements.txt` lines 3-3 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `dependency` `boto3` `==1.34.0` (`pypi`):

```text
boto3==1.34.0
```

- [e2] `src/shop/adapters/storage.py` lines 1-1 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `import`:

```text
import boto3
```

- [e3] `src/shop/reports.py` lines 5-5 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `import`:

```text
import boto3  # TODO: move behind the storage adapter
```
````

</details>

**UD-datastore-mongodb**: Use Mongodb as datastore (category datastore, introduced `c80cc5a`)

- Goes against **ADR-0001.c1** (ADR-0001: PostgreSQL is the only datastore), reported as VIOLATED. ADR: [docs/adr/0001-postgresql-only.md\#L13](docs/adr/0001-postgresql-only.md#L13) @ `c80cc5a`: PostgreSQL is the only datastore.
- `requirements.txt:2` @ `c80cc5a` declares pymongo ==4.6.1: `pymongo==4.6.1`
- `src/shop/legacy/catalog.py:3` @ `c80cc5a` imports pymongo: `from pymongo import MongoClient`

<details>
<summary>Draft ADR for UD-datastore-mongodb: suggested path docs/adr/0009-use-mongodb-for-datastore.md (shown only, not written)</summary>

````markdown
---
status: proposed (draft)
date: 2026-01-01
driftwarden-record: UD-datastore-mongodb
driftwarden-commit: c80cc5a0effcd4597b75533195e1bbde44020a32
---

# Use Mongodb for datastore

## Context and Problem Statement

The code at commit `c80cc5a0effc` uses Mongodb as datastore: 2 production occurrences in 2 files, cited below. No ADR in this repository records that decision. Mongodb was introduced by commit `c80cc5a0effc` (2026-01-01).

**This choice goes against an existing decision:** `ADR-0001` (`PostgreSQL is the only datastore`), reported as VIOLATED. The ADR lines are quoted under "Decisions this choice goes against" below. Accepting this draft as it stands would leave decisions that contradict each other.

This draft was generated by DriftWarden from the repository history. Every commit and source line it cites was checked against the repository; the repository does not record why the choice was made, so the reasons are left as TODO items for the team to fill in before accepting it.

## Considered Options

* Mongodb (in use)
* TODO: confirm which alternatives were considered.

## Decision Outcome

Chosen option: "Mongodb", because TODO: confirm. The repository does not record the reasons.

TODO: confirm how this relates to `ADR-0001`: supersede or amend that decision, or remove Mongodb from the code instead of accepting this draft.

### Consequences

* TODO: confirm the good and bad consequences of this choice.

## More Information

### Decisions this choice goes against

- [ADR-0001.c1] `docs/adr/0001-postgresql-only.md` lines 13-13 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, decision `ADR-0001` (`PostgreSQL is the only datastore`), reported as VIOLATED:

```text
PostgreSQL is the only datastore.
```

### Introducing commits

- Commit `c80cc5a0effcd4597b75533195e1bbde44020a32`, 2026-01-01: `fixture`

### Where it was introduced

- [e1] `requirements.txt` lines 2-2 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
pymongo==4.6.1
```

- [e2] `src/shop/legacy/catalog.py` lines 3-3 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
from pymongo import MongoClient
```

### Where it is used at `c80cc5a0effc`

- [e1] `requirements.txt` lines 2-2 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `dependency` `pymongo` `==4.6.1` (`pypi`):

```text
pymongo==4.6.1
```

- [e2] `src/shop/legacy/catalog.py` lines 3-3 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `import`:

```text
from pymongo import MongoClient
```
````

</details>

**UD-queue-kafka**: Use Kafka as queue / message broker (category queue, introduced `c80cc5a`)

- Goes against **ADR-0005.c1** (ADR-0005: Message broker), reported as VIOLATED. ADR: [docs/adr/0005-message-broker.md\#L13](docs/adr/0005-message-broker.md#L13) @ `c80cc5a`: We will use RabbitMQ as the message broker.
- `requirements.txt:6` @ `c80cc5a` declares kafka-python ==2.0.2: `kafka-python==2.0.2`
- `src/shop/events.py:1` @ `c80cc5a` imports kafka: `from kafka import KafkaProducer`

<details>
<summary>Draft ADR for UD-queue-kafka: suggested path docs/adr/0010-use-kafka-for-queue.md (shown only, not written)</summary>

````markdown
---
status: proposed (draft)
date: 2026-01-01
driftwarden-record: UD-queue-kafka
driftwarden-commit: c80cc5a0effcd4597b75533195e1bbde44020a32
---

# Use Kafka for queue / message broker

## Context and Problem Statement

The code at commit `c80cc5a0effc` uses Kafka as queue / message broker: 2 production occurrences in 2 files, cited below. No ADR in this repository records that decision. Kafka was introduced by commit `c80cc5a0effc` (2026-01-01).

**This choice goes against an existing decision:** `ADR-0005` (`Message broker`), reported as VIOLATED. The ADR lines are quoted under "Decisions this choice goes against" below. Accepting this draft as it stands would leave decisions that contradict each other.

This draft was generated by DriftWarden from the repository history. Every commit and source line it cites was checked against the repository; the repository does not record why the choice was made, so the reasons are left as TODO items for the team to fill in before accepting it.

## Considered Options

* Kafka (in use)
* TODO: confirm which alternatives were considered.

## Decision Outcome

Chosen option: "Kafka", because TODO: confirm. The repository does not record the reasons.

TODO: confirm how this relates to `ADR-0005`: supersede or amend that decision, or remove Kafka from the code instead of accepting this draft.

### Consequences

* TODO: confirm the good and bad consequences of this choice.

## More Information

### Decisions this choice goes against

- [ADR-0005.c1] `docs/adr/0005-message-broker.md` lines 13-13 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, decision `ADR-0005` (`Message broker`), reported as VIOLATED:

```text
We will use RabbitMQ as the message broker.
```

### Introducing commits

- Commit `c80cc5a0effcd4597b75533195e1bbde44020a32`, 2026-01-01: `fixture`

### Where it was introduced

- [e1] `requirements.txt` lines 6-6 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
kafka-python==2.0.2
```

- [e2] `src/shop/events.py` lines 1-1 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, introduced:

```text
from kafka import KafkaProducer
```

### Where it is used at `c80cc5a0effc`

- [e1] `requirements.txt` lines 6-6 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `dependency` `kafka-python` `==2.0.2` (`pypi`):

```text
kafka-python==2.0.2
```

- [e2] `src/shop/events.py` lines 1-1 at `c80cc5a0effcd4597b75533195e1bbde44020a32`, `import`:

```text
from kafka import KafkaProducer
```
````

</details>

## Holding (1)

<details>
<summary>Show 1 holding claim(s)</summary>

- **ADR-0004.c1** (ADR-0004: Structured logging)
  - Rule: `require [structlog]`
  - ADR: [docs/adr/0004-structured-logging.md\#L13](docs/adr/0004-structured-logging.md#L13) @ `c80cc5a`: We will use structlog for logging.
  - Why: required structlog present (e1, e2)
  - Evidence:
    - `requirements.txt:4` @ `c80cc5a` declares structlog ==24.1.0: `structlog==24.1.0`
    - `src/shop/log.py:1` @ `c80cc5a` imports structlog: `import structlog`

</details>

## Unknown (1)

- **ADR-0007.c1** (ADR-0007: Health endpoint)
  - Rule: `free "Every service exposes /healthz"`
  - ADR: [docs/adr/0007-health-endpoint.md\#L4](docs/adr/0007-health-endpoint.md#L4) @ `c80cc5a`: free: "Every service exposes /healthz"
  - Why: rules cannot decide: free-form claim: no deterministic rule

## Grounding summary

| Check | Total | Verified | Pass rate |
|---|---:|---:|---:|
| G1 | 22 | 21 | 95.5% |
| G2 | 51 | 49 | 96.1% |
| G3 | 13 | 13 | 100.0% |
| G4 | 35 | 35 | 100.0% |
| G5 | 29 | 29 | 100.0% |
| G6 | 0 | 0 | n/a |
| **All** | 150 | 147 | 98.0% |

## Drift timeline

| Claim | First violating commit | Parent | Date | Subject | Grounding |
|---|---|---|---|---|---|
| ADR-0001.c1 | `c80cc5a` | root commit | 2026-01-01 | fixture | VERIFIED (G4) |
| ADR-0002.c1 | `c80cc5a` | root commit | 2026-01-01 | fixture | VERIFIED (G4) |
| ADR-0005.c1 | `c80cc5a` | root commit | 2026-01-01 | fixture | VERIFIED (G4) |

The first violating commit is where the current violation started on the first-parent history, re-checked by the G4 verifier. History of up to 300 commits is searched exhaustively.

---

Generated by DriftWarden 0.0.1. Only findings whose evidence passed a deterministic verifier are shown as facts; everything else is under Could not verify.
