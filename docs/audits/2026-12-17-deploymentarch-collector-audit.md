# Audit: DeploymentArch "Collector Agent" references (2026-12-17)

**Scope:** the 3 `csrmfc-ai/collector` lines in `src/components/DeploymentArch.jsx`, which came from the SentinelGRC rename in PR #16. That PR asked for the image to be verified. Related claims elsewhere in the repo are included.
**Method:** repo search plus read-only GovCloud checks. Nothing was changed.

## Findings

| # | Location | What it says | Reality |
|---|---|---|---|
| 1 | `DeploymentArch.jsx:63` (step s3 actions) | "Admin runs ONE command: `docker run -e TOKEN=xxx -e ORG=xxx csrmfc-ai/collector:latest`" | **No such image.** There is no collector source anywhere in the repo, and GovCloud ECR has **no repositories** (`describe-repositories` returns empty). An unqualified `csrmfc-ai/collector` reference resolves to **Docker Hub**, a commercial registry, which conflicts with the GovCloud-only hosting rule. |
| 2 | `DeploymentArch.jsx:215` (architecture diagram, "CSRMFC AI COLLECTOR AGENT" box) | `docker run -d -e TOKEN=<your-token> -e ORG=<org-id> csrmfc-ai/collector`, described as "Docker container or Windows Service" | Same as #1. Neither a container nor a Windows Service exists. |
| 3 | `DeploymentArch.jsx:329` (change-request checklist) | "Deploy CSRMFC AI Collector Agent on dedicated VM: `docker run csrmfc-ai/collector` OR Windows Service install — 30 minutes" | Same as #1. A "30 minutes" estimate for a product that hasn't been built. |
| 4 (related) | `ProductRoadmap.jsx:53` | `cloud: … status:"done", note:"API-based, cloud-to-cloud or collector agent"` | "done" depends on a collector agent that doesn't exist. Handed to the ProductRoadmap "done" status audit. |
| 5 (related) | `DeploymentArch.jsx` change-request list | "Collector VM → 52.61.0.0/16 (AWS GovCloud us-gov-west-1)" | Not verified here. Customer firewall rules should come from the published AWS IP ranges, or better, from a fixed egress endpoint we control, rather than a hard-coded /16. |

## Exposure
- `DeploymentArch` and `ProductRoadmap` are **internal planning pages** (`src/demo/internalPages.jsx`).
- Production builds alias them to a stub (`vite.config.js`), `App.jsx` hides their navigation entries, and the `deploy-frontend` guard checks `dist/`. **Production users never see these claims.**
- They **do** render in demo and dev builds. If a demo build is shown to a prospect, the collector reads as a shipped, one-command product.

## Recommendation (needs decision from Fred)
- **(a) Relabel (recommended).** Mark the collector as **PLANNED – not yet built** in all 3 places. Replace the runnable `docker run` lines with a non-runnable placeholder, for example `<GovCloud ECR>/csrmfc-ai/collector (planned)`, so no Docker Hub name is shown. Drop the "30 minutes" estimate.
- **(b) Remove.** Delete the collector step, diagram box and checklist items until the agent exists, and leave the file-import and API paths.
- **(c) Build it.** Out of scope for the Jan 4 ship (see the scanner pivot); it would need its own design and ATO boundary analysis.

Separately, the roadmap audit should either downgrade the `cloud` row's `done` status or reword its note so it doesn't depend on the collector.
