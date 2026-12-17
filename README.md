# Quatinit

**Quantum-safe messaging, built and attacked in simulation.** Quatinit combines quantum key distribution (BB84), NIST post-quantum cryptography (ML-KEM-768, ML-DSA-65) and Gottesman–Chuang quantum digital signatures into one secure channel, then tests it in a red-team arena where every defence is pinned by a regression test.

**Live demo:** [madsank.github.io/Quanting-It](https://madsank.github.io/Quanting-It/): type a sentence and watch it become hash bits, photons and ciphertext on its way from Alice to Bob, then drag Eve's dial to see how quickly an eavesdropper gets caught.

---

## What it does

| Layer | What it protects | Implementation |
|---|---|---|
| **Photons** | Shared key that reveals any eavesdropper | Photon-level BB84 with weak coherent pulses, decoy states, Cascade error correction, finite-size bounds and Toeplitz privacy amplification (`src/qsc/bb84.py`, `src/qsc/physics.py`) |
| **Lattices** | Key exchange and identity a quantum computer cannot break | ML-KEM-768 + X25519 hybrid key agreement, ML-DSA-65 signatures (`src/qsc/v3.py`) |
| **One-time quantum signatures** | Message authorship with transferability to a third party | Gottesman–Chuang QDS: 32 positions, 128-bit keys, quantum fingerprints checked by destructive controlled-SWAP tests on Qiskit Aer (`src/qds_signer.py`, `src/swap_test.py`) |
| **Data plane** | Confidentiality and integrity of every message | AES-256-GCM with per-direction keys and IVs, a per-message ratchet with a bounded skip window, replay rejection and length padding |

## Architecture

The protocol went through four versions, each built from what the previous one got wrong:

| Version | Design | Status |
|---|---|---|
| **v0** | Signed packet (GC-QDS + ML-DSA tag), message sent in clear | Baseline |
| **v1** | BB84 key + AES-256-GCM | First draft |
| **v2** | Authenticated BB84 with decoys, ML-KEM + X25519 + QKD combined by HKDF, ratchet, signed packets | Hardened |
| **v3** | Two independent parties; three-message hybrid handshake over a SHA3 transcript hash, one ML-DSA signature and Finished MAC per side; QKD under an explicit policy (`required` / `preferred` / `off`) with MAC-authenticated post-processing; separate keys per direction | **Recommended** |

Measured over five honest sessions each (three messages):

| | v1 | v2 | v3 |
|---|---|---|---|
| Seconds per session | 0.06 | 1.05 | 1.26 |
| Data on the wire | 70 kB | 1,220 kB | 387 kB |
| Safe replies from Bob | no | no | yes |
| Plaintext read by a passive tap | 0.00 | 0.00 | 0.00 |

## Red-team arena

`redteam/` scores attack plugins against every version using hidden plaintexts the attacker never sees:

```bash
python -m redteam.judge redteam/attacks/example_passive.py --versions v0 v1 v2 v3
```

Five rounds of design review found and fixed issues ranging from a missing-signature bypass and unambiguous hashing to a Cascade error-correction bug that occasionally leaked enough parity to leave no secret key. Every finding, its fix and the test that keeps it fixed are recorded in [docs/HARDENING.md](docs/HARDENING.md).

## Quick start

```bash
git clone https://github.com/MadSank/Quanting-It
cd Quanting-It
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt      # macOS/Linux: .venv/bin/pip
```

| Run | Command |
|---|---|
| Streamlit console (sign, verify, Bell tests, threat lab) | `streamlit run app.py` |
| CLI demo | `python demo.py` |
| Send messages over a chosen version | `python -m redteam.sender --version v3 --msg "hello"` |
| Test suite (206 tests) | `python -m pytest tests` |
| Website locally | `python -m http.server 8602 --directory website/site` |

Tested on Python 3.13 with `cryptography` 50, which provides ML-KEM and ML-DSA.

## Project layout

```
src/qsc/        quantum-safe channel: BB84, photon physics, v0–v3 protocols, wire model
src/            GC quantum digital signatures, SWAP tests, teleportation, E91/CHSH monitoring
src/ui/         Streamlit console theme and layout
redteam/        sender, judge and attack-plugin interface
tests/          206 tests, including the hardening regression suite
website/site/   interactive explainer (static, deployed by GitHub Actions)
docs/           hardening record and IBM hardware notes
```

## Limitations

- Everything runs in simulation: photons, detectors and quantum memory are modelled in Python and Qiskit Aer, not on optical hardware.
- BB84 post-processing still runs as one simulated function for both parties; the handshake and data plane are fully separated.
- The GC layer signs 32 bits of a session-bound hash; a deployment relying on it alone should use 128 or more positions.
- Identity keys are generated per session; real use needs out-of-band key exchange and revocation.

See [docs/HARDENING.md](docs/HARDENING.md) for the full list.
