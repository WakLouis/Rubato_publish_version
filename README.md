# Rubato: Spending Playback Slack in the Network to Tame Encrypted Video Bursts

Official Intel Tofino (P4₁₆) and ns-3 implementations of **Rubato**, an in-network burst-smoothing system for encrypted video-on-demand (VoD) traffic.

## Overview

Buffer-driven VoD clients download video segments in ON/OFF bursts—short, high-rate transfers separated by idle intervals. When multiple encrypted video flows enter their ON periods simultaneously at a shared egress link, they trigger transient microbursts and queue buildup even when average link utilization is moderate, inflating tail latency for co-existing latency-sensitive traffic. Endpoint pacing requires video-provider deployment, while conventional in-network rate limiting lacks playback awareness to know how much delay each video flow can safely absorb.

**Rubato** converts the playback slack accumulated through client prefetching into safe per-flow delay budgets and reshapes video delivery inside the network without reducing long-term throughput or modifying endpoints:

- **Encrypted Video Identification:** Combines lightweight data-plane DNS/candidate digests with control-plane behavioral confirmation over recurring burst patterns.
- **DBSP (Delay-Budget-Aware Smoothing Planner):** Computes per-flow release rates subject to playback-slack budgets, egress capacity, and switch buffer limits, with per-hop delay accounting.
- **DQA (Demand-Balanced Queue Allocation):** Deterministically maps active video flows onto a finite pool of hardware queues (`q1..qN`, keeping `q0` for non-video traffic) balanced by average service demand.
- **In-Network Shaping & Scheduling:** Selects per-packet queue IDs in P4 and enforces group token-bucket shaping and byte-based DWRR through the Tofino Traffic Manager (and `RubatoQueueDisc` in ns-3).
- **PD-ECN (Playback-Deadline ECN):** Selectively signals a small subset of active flows using remaining DBSP delay budgets to mitigate residual overlap (implemented in the ns-3 module).

### Key Highlights

- **Accurate identification:** Covers over **90%** of video flows within 25 s at a **0.035%** false-positive rate in trace replay.
- **Large-scale ns-3 evaluation:** Reduces aggregate stalls by **58.1%**, latency-sensitive P99.9 latency by **79.1%**, and peak ingress by **3.3%**, while changing mean ingress by only **0.53%**.
- **Tofino 2 hardware testbed:** Reduces sensitive-request P95 completion time by **19.1%** relative to uncontrolled traffic and cuts the fraction exceeding 100 ms from **40.9%** to **20.5%**, keeping video receive-rate variation within **3.7%**.
- **Low overhead:** DBSP plans over 20,000 flows in **3.9 ms**, and every Tofino 2 hardware resource stays at or below **20%** utilization.

## Repository Structure

```text
.
├── p4/                       # Intel Tofino 1/2 P4_16 data plane, controller, and native planner
│   ├── README.md             # Detailed hardware build, runtime, and execution guide
│   ├── p4src/rubato.p4       # Tofino 1/2 data plane (parsing, observation, queue selection)
│   ├── control/              # Python BF-RT/TM controller, identification, DQA, and watchdog
│   ├── planner/              # Native C++17 DBSP/DQA planner (dbsp_planner)
│   ├── config/               # Runtime switch configuration and calibrated platform profiles
│   └── scripts/              # Build, switchd launch, and controller scripts
└── ns-3/                     # Reusable ns-3 contrib module (contrib/rubato)
    ├── README.md             # Detailed ns-3 integration and API guide
    ├── CMakeLists.txt
    └── model/                # DbspSolver, AllocateDqaQueues, RubatoQueueDisc, PecnQuota
```

### Component Mapping

| System Component | Tofino P4 / Control Plane (`p4/`) | ns-3 Module (`ns-3/`) |
|---|---|---|
| Video Identification | P4 candidate/DNS digests + `behavior.py`, `video_identity.py` | Supplied by simulation scenario |
| DBSP Planner | Native `dbsp_planner` + `online_planner.py` | `DbspSolver` (`dbsp-solver.{h,cc}`) |
| DQA Queue Allocation | `online_planner.py` + TM queue installation | `AllocateDqaQueues` (`dqa-allocation.h`) |
| Shaping & Scheduling | P4 queue selection + Tofino TM shaping & DWRR (`rubato_controller.py`) | `RubatoQueueDisc` (`rubato-queue-disc.{h,cc}`) |
| PD-ECN Feedback | — *(evaluated in ns-3)* | `PecnQuota` (`pecn-quota.h`) + `RubatoQueueDisc` |

## Getting Started

### 1. Intel Tofino 1 / Tofino 2 Prototype

**Requirements:**
- Intel/Barefoot P4 Studio SDE (Tofino 1 or Tofino 2) with Python BF-RT and Traffic Manager bindings
- C++17 compiler (for the native DBSP/DQA planner)
- Python 3 (optional: `PyYAML`; default config is JSON-compatible YAML)

Review the deployment port, capacity, and queue settings in `p4/config/rubato_config.yaml`, then build the P4 program and native planner:

```bash
cd p4
export SDE_DIR=/path/to/bf-sde

./scripts/build_p4.sh tf2      # use tf1 for Tofino 1
./scripts/build_planner.sh
```

Start `switchd` and launch the controller:

```bash
./scripts/start_switchd.sh
./scripts/run_controller.sh --install-ports --install-tm
```

Pass `--dry-run` to verify configuration and planner logic without programming switch state. See [p4/README.md](p4/README.md) for full lifecycle details and runtime options.

### 2. ns-3 Simulation Module

Copy `ns-3/` into an ns-3 source tree as `contrib/rubato` and build the `rubato` library:

```bash
cp -r ns-3 /path/to/ns-3/contrib/rubato
cd /path/to/ns-3
./ns3 configure --build-profile=optimized
./ns3 build rubato
```

See [ns-3/README.md](ns-3/README.md) for the step-by-step integration API (`DbspSolver`, `AllocateDqaQueues`, `RubatoQueueDisc`, and `PecnQuota`).

## Citation

If you use Rubato in your research, please cite:

```bibtex
@misc{rubato2026,
  title  = {Rubato: Spending Playback Slack in the Network to Tame Encrypted Video Bursts},
  author = {Lin, Jingyang and others},
  year   = {2026}
}
```

## Contact

For questions or feedback, please open an issue on GitHub.
