# AgentPassport

A Know-Your-Agent (KYA) trust layer for autonomous agents running on Google AX.

Platforms such as Google AX make it easy to run thousands of agents in isolated sandboxes, but they do not answer the question every service on the receiving end will ask: which agent is this, who is responsible for it, what is it allowed to do, and should I still trust it?

AgentPassport gives every AX task a verifiable passport, signs its outbound requests, lets third-party services check them, and watches agent behaviour at runtime so that a hijacked agent can be stopped within seconds.

## Status

Proposal and system design, with a first version of the relying-party side and the console. This is a graduation project at Hacettepe University, Department of Computer Engineering. The repository holds the design document (Draft v0.3, October 2026), aligned with Google AX release v0.3.0, and the project proposal.

## Relying-party side and console

The verifier SDKs for Spring Boot and Go, two demo services, the web console and an attack suite for this layer. They work with development stand-ins so far, not yet with the real passport authority and signing proxy.

- [How to run and use them](docs/relying-party.md)
- [Formats to agree on](integration/FORMATS.md), with a checker for the other components

## Design document

- [Design document (PDF)](docs/AgentPassport_Design_Document.pdf)
- LaTeX source: [`docs/main.tex`](docs/main.tex) and [`docs/sections/`](docs/sections/)
- Figures: [`docs/figures/`](docs/figures/)

## Project proposal

[`docs/proposal/project_proposal.md`](docs/proposal/project_proposal.md) answers the five sections of the university's project proposal form (summary, problem definition and literature review, solution plan, methodology, outcome and impact). It reuses the figures in `docs/figures/` and follows the figure numbering of the design document.

To build the PDF, run XeLaTeX from `docs/`. The fonts Bitstream Charter, Liberation Sans and DejaVu Sans Mono must be installed.

```sh
cd docs
latexmk -xelatex main.tex
```

## License

[Apache License 2.0](LICENSE)
