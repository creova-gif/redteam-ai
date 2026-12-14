# RedTeam-AI: Open-Core Continuous Adversarial Security & Red-Teaming Console

- **Full Spec:** [RedTeam-AI: Open-Core Continuous Adversarial Security & Red-Teaming Console](https://docs.google.com/document/d/1SaTp_Fp3uV0q6HfrmSScMqD6gkz6jGPvV_fCE3Hc8yg/edit?usp=drivesdk&ouid=110227624285917376281)
- **Roadmap:** [00 - Sorvex Labs](https://docs.google.com/document/d/1mg1C239N5HJAvd8HAl2oJxnJRkkxJv0Fdq8p9hslbyA/edit?usp=drivesdk&ouid=110227624285917376281)

## Goal
Continuous automated red-teaming console attacking agents with prompt injection, RAG poisoning, and tool misuse using deterministic canary breach detectors.

## Day 1–5 Quickstart
- [x] Curate 40+ categorized attack payloads across prompt leak, indirect RAG injection, tool misuse, and PII extraction
- [x] Implement deterministic canary-token breach detectors (zero LLM-judge flakiness)
- [x] Build 3 intentionally vulnerable FastAPI demo agents and verify >=95% detection recall
- [x] Output structured Markdown/JSON vulnerability report + GitHub Actions PR security gate
