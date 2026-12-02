# SecureLogPath Mini-Project Report

## Abstract

SecureLogPath is an open-source mini-SIEM demonstrator for learning how security events can be submitted, validated, analyzed, and presented to an analyst. It combines a React and Vite dashboard, a FastAPI backend, and a PostgreSQL database. Docker Compose runs the local services together. Forwarders submit encrypted JSON Lines (JSONL) events; the backend validates and decrypts the event bundles, processes accepted records, applies configured signatures, and stores logs and alerts. Analysts can search logs and alerts, inspect a modeled network topology, calculate paths, simulate containment, run algorithm benchmarks, and receive alerts through Server-Sent Events (SSE).

The project centralizes educational algorithm implementations in the root `algorithms/` package. These include KMP pattern matching, heap-based Dijkstra shortest paths, randomized three-way QuickSort, binary-search bounds, Monte Carlo proportion estimation, and RSA arithmetic helpers. Secure ingestion uses the `cryptography` library with RSA-OAEP and AES-256-GCM; the educational RSA implementation is not used to protect uploads. Manual checks with synthetic data demonstrated encrypted ingestion, signature detection, investigation queries, modeled path analysis, simulated containment, benchmarks, and SSE alert delivery. SecureLogPath is an academic demonstrator, not a production SIEM: it uses synthetic data and does not control real infrastructure.

## Chapter 1: Introduction

### 1.1 Background

Security information and event management (SIEM) systems collect and analyze events from multiple sources. A practical monitoring workflow combines ingestion, validation, storage, detection, search, and analyst review. SecureLogPath was developed as a small project that demonstrates these ideas through a web interface and a documented API.

### 1.2 Problem statement

The individual stages of a security monitoring workflow can be difficult to understand when presented separately. This project brings selected stages into one demonstrator so a user can submit a synthetic event, see its validation and detection results, search safe metadata, and explore a simulated topology.

### 1.3 Objectives

- Provide role-based workflows for Admin, Analyst, and Forwarder users.
- Accept bounded encrypted JSONL uploads and validate records before processing.
- Detect configured patterns in decrypted event data and persist matching alerts.
- Support log and alert search, topology path analysis, and simulated containment.
- Demonstrate selected algorithms through a centralized Python package.
- Provide repeatable local deployment and a public preview deployment.

### 1.4 Scope and limitations

The project uses synthetic log events and a seeded, modeled topology. Containment changes only the application's simulated graph state; it does not send commands to firewalls, endpoints, routers, or cloud services. The project does not include live packet capture, endpoint agents, enterprise integrations, high availability, or production-scale throughput guarantees. Background ingestion jobs run in-process and are not a durable distributed queue. The educational RSA arithmetic implementation must not be used to protect real data.

## Chapter 2: Literature and Similar Work

### 2.1 Wazuh

Wazuh is a security monitoring platform that collects events from agents, syslog sources, and other integrations. Its analysis process decodes log messages, matches fields against built-in or custom rules, and generates alerts for dashboard investigation [12]. This is similar at a high level to SecureLogPath's ingest, detection, and analyst-search workflow. SecureLogPath is much smaller: it accepts encrypted synthetic JSONL uploads and demonstrates a limited configured-signature pipeline rather than providing Wazuh's endpoint monitoring and broad collection ecosystem.

### 2.2 Elastic Security

Elastic Security provides SIEM detection rules that evaluate event data and generate alerts when rule criteria are met [13]. This relates to SecureLogPath's signature-driven detection and persisted alert feed. SecureLogPath does not attempt feature parity with Elastic Security; it implements a deliberately narrow educational workflow and a small set of configured signatures.

### 2.3 Position of SecureLogPath

The comparison below is qualitative and describes project scope, not a performance or security ranking.

| Aspect | Wazuh / Elastic Security | SecureLogPath |
|---|---|---|
| Intended use | Security monitoring and SIEM capabilities for operational environments | Academic mini-project and algorithm demonstrator |
| Event sources | Agents, integrations, and configurable event/data sources | Synthetic encrypted JSONL uploads from Forwarder users |
| Detection | Larger configurable or prebuilt rule/detection ecosystems | Small configured signature set demonstrated with KMP matching |
| Analysis interface | Full security monitoring dashboards and workflows | Compact dashboard for logs, alerts, topology, and benchmarks |
| Response | Product-specific security workflows and integrations | Simulated graph-edge blocking only; no external action |

The project contribution is the integration of a secure synthetic-ingestion path, role-based workflows, algorithm demonstrations, and simulated investigation features in a small, reproducible application. It does not claim a new SIEM algorithm or replace the referenced platforms.

## Chapter 3: Methodology and Actual Work

### 3.1 Tools and technologies

| Component | Technology | Responsibility |
|---|---|---|
| Web client | React and Vite | Dashboard and role-based workflows |
| API | FastAPI and Python | Authentication, ingestion, investigation, analytics, and SSE |
| Database | PostgreSQL; TimescaleDB image in local Compose | Users, jobs, logs, alerts, audit events, topology, and benchmark history |
| Web server / proxy | Nginx | Serves the frontend and proxies API requests |
| Local deployment | Docker Compose | Runs frontend, API, and database services together |
| Algorithm package | Root `algorithms/` Python package | Canonical educational algorithms imported by the application |

### 3.2 System architecture

```text
Forwarder / Analyst / Admin
             |
             v
       React dashboard
             |
             v
   Nginx frontend proxy
             |
             v
       FastAPI backend --------> algorithms/ package
             |
             v
        PostgreSQL
```

The frontend calls backend operations and contains no duplicate algorithm implementations. The API delegates algorithmic work to `algorithms/`. In local Compose, the database is available on the internal container network and its data is stored in a named volume.

### 3.3 Methodology and processing flow

The main workflow moves from authenticated upload to analyst review:

```text
Forwarder signs in
        |
        v
Fetch active public key
        |
        v
Encrypt each sensitive event with AES-256-GCM
Wrap each event key with RSA-OAEP (SHA-256)
        |
        v
Submit bounded JSONL upload
        |
        v
Validate file, line count, JSON, and envelope schema
        |
        v
Queue in-process job -> decrypt and validate accepted events
        |
        v
Match configured signatures through algorithms/kmp_matcher.py
        |
        v
Persist safe log metadata and matching alerts
        |
        v
Analyst searches logs/alerts, inspects topology, or receives SSE alerts
```

Malformed lines are rejected with safe error codes. Upload size and line limits bound the request. The job status records accepted and rejected counts. Sensitive plaintext is handled in memory and is excluded from ordinary searchable log fields.

### 3.4 Data protection

Each event's sensitive bundle is encrypted with a fresh AES-256-GCM data key. RSA-OAEP with SHA-256 wraps that key for the backend. Selected envelope metadata is authenticated as associated data, so modifying those fields causes decryption authentication to fail. The secure ingestion implementation uses the `cryptography` library. The educational RSA arithmetic in the algorithms package is separate and is not used for upload encryption.

### 3.5 Main implemented features

**Authentication and roles.** Users sign in through the versioned API. Protected routes enforce role checks. Admins provision Forwarder and Analyst accounts. Passwords are stored as Argon2 hashes, and user APIs do not return passwords or access tokens.

**Encrypted ingestion and detection.** Forwarders retrieve the active public key and upload bounded JSONL files. The API validates each line, decrypts accepted envelopes, applies configured signatures, and persists logs, ingestion jobs, line errors, and alerts.

**Investigation and analytics.** Analyst and Admin users can search logs and alerts by safe metadata, inspect the seeded topology, calculate modeled shortest paths, and simulate blocking or restoring topology edges. Benchmark operations compare randomized QuickSort with Python's built-in sorting and return a seeded Monte Carlo proportion estimate. Alert updates are streamed over SSE with event IDs for reconnection.

### 3.6 Project contribution / novelty

The contribution of this mini-project is the integration of several demonstrable concepts in one small codebase:

- Per-event authenticated encryption in a JSONL ingestion workflow.
- Separation of safe searchable metadata from encrypted sensitive event content.
- One canonical `algorithms/` directory used by application code and algorithm tests.
- A single dashboard linking ingest, signature detection, search, graph analysis, and benchmarks.
- Explicitly simulated containment that cannot act on real infrastructure.

These are integration and educational contributions; the project does not claim to invent KMP, Dijkstra, RSA, or the other algorithms it demonstrates.

### 3.7 Algorithms implemented

All algorithm implementations live in the root `algorithms/` package. The backend imports these modules instead of maintaining duplicate implementations.

#### KMP pattern matching

KMP builds a longest-prefix-suffix (LPS) table so a mismatch does not require rescanning already matched text. SecureLogPath uses it to find configured signature patterns.

```python
def find_all(pattern: str, text: str) -> list[int]:
    if not pattern:
        raise ValueError("pattern must not be empty")
    matches = []
    lps = build_lps(pattern)
    text_index = pattern_index = 0
    while text_index < len(text):
        if text[text_index] == pattern[pattern_index]:
            text_index += 1
            pattern_index += 1
            if pattern_index == len(pattern):
                matches.append(text_index - pattern_index)
                pattern_index = lps[pattern_index - 1]
        elif pattern_index:
            pattern_index = lps[pattern_index - 1]
        else:
            text_index += 1
    return matches
```

For text length `N` and pattern length `M`, the time complexity is **O(N + M)** and auxiliary space is **O(M)**.

#### Dijkstra shortest path

The topology path operation uses a min-priority queue to expand the lowest-cost reachable node. Blocked edges are omitted before the graph is passed to the algorithm.

```python
distances = {start: 0.0}
previous = {}
queue = [(0.0, next(sequence), start)]

while queue:
    distance, _, node = heapq.heappop(queue)
    if distance != distances.get(node):
        continue
    for neighbor, weight in graph.get(node, ()):
        candidate = distance + float(weight)
        if candidate < distances.get(neighbor, math.inf):
            distances[neighbor] = candidate
            previous[neighbor] = node
            heapq.heappush(queue, (candidate, next(sequence), neighbor))
```

With a binary heap, the time complexity is **O((V + E) log V)**. The graph path cost is a risk-to-cost heuristic, not a probability of compromise.

| Algorithm | Project use | Complexity / interpretation |
|---|---|---|
| Randomized three-way QuickSort | Benchmark sorting demonstration | Expected **O(N log N)**; worst case **O(N²)** |
| Binary-search bounds | In-memory boundary and half-open time-window demonstrations | **O(log N)** on sorted data; operational searches use indexed database predicates |
| Finite-population Monte Carlo | Estimate a proportion from a seeded sample | **O(k)** sample work, plus optional **O(N)** exact baseline within a configured limit |
| RSA arithmetic and CRT | Educational arithmetic implementation | Not used for the secure upload path |

### 3.8 Deployment method

Locally, the services run through Docker Compose. The operator configures `.env`, generates and protects the ingestion key, and opens the application at `http://localhost:8080`. The Render Blueprint defines a frontend, API, and PostgreSQL service. The public preview URLs are:

- Frontend: [https://securelogpath-frontend.onrender.com/](https://securelogpath-frontend.onrender.com/)
- Backend: [https://securelogpath-api.onrender.com/](https://securelogpath-api.onrender.com/)

Render free services may sleep when idle. For the demo, open the backend URL first and wait for it to respond; a `{"detail":"Not Found"}` response from the backend root is expected. Then open the frontend and wait for **Services ready**. This is a preview deployment, not a production recommendation: the API is publicly addressable, free web services may sleep, and free database resources have storage, retention, and backup limitations [9], [10]. Demo credentials should be issued separately to the reviewer and must not be printed in this report.

## Chapter 4: Results and Discussion

### 4.1 Manual results

Manual verification used synthetic events. One encrypted sample completed with **1 accepted** line and **0 rejected** lines. The event generated a **high** severity `SIG-SQLI-UNION-SELECT` alert. Log and alert searches returned the corresponding records. The topology path from `internet` to `db-server-01` was reachable through four edges with modeled cost **29.6**. Simulated containment returned `simulated_only: true`. An SSE connection delivered the alert with an event ID.

The benchmark screenshot shows a dataset size of **5,000**, seed **42**, QuickSort time **56.2521 ms**, Python built-in sort time **0.6454 ms**, Monte Carlo estimate **49.8%**, exact baseline **50.2%**, and 95% interval **45.7%–53.9%**. The result indicated that the sort outputs matched. Timing is machine- and load-dependent and should be treated as one observed run, not a general performance claim.

The 1,000-line upload screenshot was captured while processing and showed **22 accepted so far, 0 rejected**. It does not establish that all 1,000 records completed; the report therefore does not claim full-batch completion.

### 4.2 Screenshots

All screenshots below were captured from the **local demo**. They illustrate the interface and observed workflows; they are not Render deployment screenshots.

![SecureLogPath overview dashboard](report_images/figure-4-1-overview.png)

*Figure 4.1: Admin overview dashboard before synthetic events were uploaded.*

![SecureLogPath team access screen](report_images/figure-4-2-team-access.png)

*Figure 4.2: Admin team access page showing role descriptions. No password is visible.*

![Encrypted JSONL ingestion job](report_images/figure-4-3-ingestion.png)

*Figure 4.3: Forwarder upload page showing a 1,000-line encrypted JSONL job while processing; 22 lines were accepted and none rejected at capture time.*

![SecureLogPath alert feed](report_images/figure-4-4-alerts.png)

*Figure 4.4: Persisted high-severity SQL injection detections in the alert feed.*

![SecureLogPath log search results](report_images/figure-4-5-log-search.png)

*Figure 4.5: Log search filtered to `demo_http_request` events with high-severity detections.*

![SecureLogPath topology path analysis](report_images/figure-4-6-topology.png)

*Figure 4.6: Modeled route from the internet to the database server, with four hops and modeled cost 29.6.*

![SecureLogPath simulated containment](report_images/figure-4-7-containment.png)

*Figure 4.7: Topology page after a simulated edge block. The screenshot shows the app-server-to-database-server edge blocked; this affects only the demo graph.*

![SecureLogPath benchmark results](report_images/figure-4-8-benchmark.png)

*Figure 4.8: Benchmark dashboard showing randomized sorting and Monte Carlo results for 5,000 generated values.*

### 4.3 Comparison and discussion

The randomized QuickSort result was checked against Python's built-in `sorted` implementation; the output matched. In the displayed run, built-in sorting completed faster than the project's educational randomized QuickSort. This demonstrates that the custom algorithm is included for algorithm study, not because it is expected to outperform a mature language runtime implementation.

The Monte Carlo estimate (**49.8%**) was close to the exact full-scan baseline (**50.2%**) for the displayed run. Its confidence interval expresses sampling uncertainty under the implemented approximation. It is not a probability that a security event is malicious. No controlled performance comparison against Wazuh or Elastic Security was conducted because those products and SecureLogPath have different architectures, datasets, and intended uses. The related-work comparison in Chapter 2 is qualitative only.

### 4.4 Conclusion

SecureLogPath met its mini-project objective of demonstrating an end-to-end security-event workflow with encrypted synthetic ingestion, configured signature detection, persistent alerts, analyst search, modeled path analysis, simulated containment, benchmarks, and live alert delivery. It also demonstrates how selected algorithms can be centralized and reused by the application.

The result remains an academic demonstrator. It does not monitor real endpoints, ingest real organization logs, or control network infrastructure. Its in-process jobs are not durable across process interruption, and the deployment is not highly available. Future work could add a durable job queue, stronger operational monitoring, broader detection rules, and a carefully reviewed production architecture with managed secrets, backups, and access controls.

## References

Online documentation was accessed on **29 October 2026**.

1. FastAPI, “Tutorial - User Guide.” [Online]. Available: [https://fastapi.tiangolo.com/tutorial/](https://fastapi.tiangolo.com/tutorial/).
2. React, “Quick Start.” [Online]. Available: [https://react.dev/learn](https://react.dev/learn).
3. Vite, “Getting Started.” [Online]. Available: [https://vite.dev/guide/](https://vite.dev/guide/).
4. PostgreSQL Global Development Group, “PostgreSQL 17 Documentation.” [Online]. Available: [https://www.postgresql.org/docs/17/](https://www.postgresql.org/docs/17/).
5. Tiger Data, “Create and configure a hypertable.” [Online]. Available: [https://www.tigerdata.com/docs/learn/hypertables/creating-and-configuring-hypertables](https://www.tigerdata.com/docs/learn/hypertables/creating-and-configuring-hypertables).
6. Docker, “Docker Compose.” [Online]. Available: [https://docs.docker.com/compose/](https://docs.docker.com/compose/).
7. The Python Cryptographic Authority, “Authenticated Encryption,” *cryptography* documentation. [Online]. Available: [https://cryptography.io/en/latest/hazmat/primitives/aead/](https://cryptography.io/en/latest/hazmat/primitives/aead/).
8. The Python Cryptographic Authority, “RSA,” *cryptography* documentation. [Online]. Available: [https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/).
9. Render, “Deploying on Render.” [Online]. Available: [https://render.com/docs/deploys](https://render.com/docs/deploys).
10. Render, “Deploy for Free.” [Online]. Available: [https://render.com/docs/free](https://render.com/docs/free).
11. SecureLogPath project repository. [Online]. Available: [https://github.com/freejo2003/SecureLogPath](https://github.com/freejo2003/SecureLogPath).
12. Wazuh, “Data analysis.” [Online]. Available: [https://documentation.wazuh.com/current/user-manual/ruleset/](https://documentation.wazuh.com/current/user-manual/ruleset/).
13. Elastic, “Get started with Elastic Security SIEM: Detect and respond to threats.” [Online]. Available: [https://www.elastic.co/docs/solutions/security/get-started/get-started-detect-with-siem](https://www.elastic.co/docs/solutions/security/get-started/get-started-detect-with-siem).

## Chapter 5: Appendix

### Appendix A: Manual verification evidence

| Check | Observed result |
|---|---|
| Encrypted ingestion | One sample upload completed with **1 accepted** record and **0 rejected** records. |
| Signature detection | A high-severity `SIG-SQLI-UNION-SELECT` alert was stored in category `sql_injection`. |
| Log and alert search | The matching `demo_http_request` and its corresponding alert were returned. |
| Topology path | `internet` to `db-server-01` was reachable through four edges; modeled cost was **29.6**. |
| Simulated containment | The checked edge returned blocked status with `simulated_only: true`. |
| Benchmark | Sorting output matched Python `sorted`; Monte Carlo estimated **49.8%** against an exact baseline of **50.2%** in the displayed run. |
| SSE | The alert stream delivered the matching alert with an event ID. |

### Appendix B: Database migration summary

| Migration | Contents |
|---|---|
| `001_backend_core.sql` | Users, ingestion jobs, security logs, alerts, audit events, topology, and baseline topology records. |
| `002_secure_ingestion.sql` | Upload filename and digest fields, encryption key metadata, global log-ID registry, per-line validation errors, and configured detection signatures. |
| `003_investigation_analytics.sql` | Benchmark history and indexes supporting investigation queries and alert streaming. |

### Appendix C: Test data file

The local project folder contains `examples/valid_encrypted_1000.jsonl`, a synthetic 1,000-line encrypted JSONL sample of approximately 886 KB. It was generated for the local Compose key. It must not be used with the Render deployment because Render uses a different private key; create a new encrypted sample using the public key returned by the target deployment. The file contains synthetic events only.

### Appendix D: Reviewer access

The public website and backend URLs are listed in Section 3.8. Give the instructor a dedicated **Analyst** account and temporary password through an institution-approved private channel or a sealed handout. Do not put passwords, bearer tokens, database URLs, private keys, or the Admin credentials in the report, screenshots, or GitHub. Disable or rotate the reviewer account after evaluation.
