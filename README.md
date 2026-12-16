# adcs-gateway

Linux container that issues and revokes certificates on Active Directory Certificate Services (AD CS) behind a small HTTP API. It speaks AD CS's native RPC/DCOM protocols and authenticates with Kerberos, so no Windows server or extra AD CS role is needed.

## Crates

| Crate | Role |
|---|---|
| `msrpc` | DCE/RPC client: PDUs, NDR, auth (Kerberos via `sspi`), DCOM activation |
| `ca-core` | `CaBackend` trait (`issue`, `revoke`): the seam the HTTP API is tested against |
| `adcs` (next) | AD CS client: MS-ICPR `CertServerRequest`, MS-CSRA `RevokeCertificate` |
| `gateway` (next) | HTTP API on top of `ca-core` |

## AD CS protocols

| Operation | Protocol | Interface | Transport |
|---|---|---|---|
| Issue | MS-ICPR | `ICertPassage` 91ae6020-9e3c-11cf-8d7c-00aa00c091be | `ncacn_ip_tcp` (135 + dynamic) or `ncacn_np` `\pipe\cert` (445) |
| Revoke | MS-CSRA | `ICertAdminD` (DCOM) | `ncacn_ip_tcp` (135 + dynamic) |
| Auth | Kerberos (MS-KILE) | keytab, packet privacy | DC 88 |

## Network needs

| To | Port |
|---|---|
| CA | TCP 135, TCP 49152-65535 (or a fixed port pinned on the CA), optional TCP 445 |
| DC | TCP/UDP 88, 53 |

Clock within 5 minutes of the DC. No domain join; a keytab for a service account or gMSA.

## Config (planned)

| Key | Example |
|---|---|
| `ADCS_CA` | `ca01.corp.example\Corp-Issuing-CA` |
| `ADCS_TEMPLATE` | `DeviceAuth` |
| `KRB5_KEYTAB` | `/run/secrets/adcs-gateway.keytab` |

## Tests and verification

| Level | What | Runs |
|---|---|---|
| Wire | PDU/NDR bytes against spec layouts (C706, MS-RPCE) | `cargo test` |
| Backend | `adcs` against a real AD CS | `cargo test -- --ignored` with `ADCS_*` set |
| API | HTTP contract with a fake `CaBackend` | `cargo test` |
| Properties | proptest round-trips, decode never panics | `cargo test` |
| Proofs | Kani: header decode never panics; auth-trailer split stays inside the fragment | `cargo kani` in `crates/msrpc` |
| Fuzz | libFuzzer on every decoder | `cargo +nightly fuzz run pdu_decode` in `crates/msrpc/fuzz` |

## Build order

1. `msrpc`: header + bind ✅, bind_ack, request/response, fault
2. NDR for the ICPR/CSRA call arguments
3. Kerberos auth trailer + packet privacy
4. `adcs` issue (ICPR), test on a lab CA
5. DCOM activation + `adcs` revoke (CSRA)
6. `gateway` HTTP API + Dockerfile
