# Changelog

## Unreleased

- Added local VLESS_RAW TCP compatibility listener and an Xray VLESS outbound example.
- Added freedom, blackhole, ordered outbound chains, and TCP SW-to-SW outbound hops.
- Added Linux install script, systemd unit, Docker image, nginx stream example, and deployment guide.
- Added external decoy probe and an M7 checklist for pcap, timing, load, and real-network validation.
- Made unknown-index authentication perform HMAC verification using a dummy secret.
- Made the real smoke script keep each run in a unique directory so it preserves prior artifacts.
- Added concurrent multiplexed echo coverage for 64 streams (4 MiB total).
- Added a Windows PowerShell runner for tests, race detection, vet, cross-builds, carrier smoke, and long UDP tests.
- Fixed reliable-record time ratchet synchronization across peer clock skew; added a regression test.
- Added time/count epoch ratcheting to QUIC DATAGRAM records with previous-epoch replay protection and authenticated epoch advance.
- Added a UDP-load watchdog so a stalled carrier is reported as a failure instead of a false pass.
- Verified Docker image build on VPS Docker 29.10.1 and validated the nginx stream sample with `nginx -t`.
- Completed a 20-minute UDP/ratchet run from a TSPU network for h2-tunnel; direct QUIC DATAGRAM traffic from that route stopped around minute 10 before ratcheting could be observed.

The v1.0.0 release remains pending QUIC fingerprint parity, browser/DPI pcap baseline review,
sustained QUIC DATAGRAM ratchet validation on an external route (loopback VPS ratchet passed 16 minutes),
full throughput stress, and release artifact publication. The handshake timing audit is complete
for three 200-pair series on the tested TSPU route; it does not prove distribution equivalence.
- Added a uTLS-matched bad-auth/decoy timing audit with raw CSV and a two-sample KS test.
- Added a shared randomized 20–40 ms handshake response budget; three 200-pair TSPU series returned KS p-values above 0.05.
- Added configurable parallel UDP echo streams to `sw-loadtest`; a 64-stream, one-minute h2 run measured 166.7 datagrams/s on the tested TSPU route.
- Verified QUIC DATAGRAM epoch ratchet in a 16-minute live loopback VPS run; the external TSPU route still stops carrying QUIC UDP near minute 10.
- Added sustained TCP byte-stream ratchet load test and loopback TCP echo target; fixed dispatcher shutdown so active forwarders finish before the HTTP/2 handler returns.
