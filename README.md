AI-Based Code Review and Bug Detection Assistant
Measuring the security cost of LLM false-positive filtering.
MS Capstone Project — Leyla Nasirova, North American University, 2026.
Static analysis tools report far more warnings than a team can act on. A growing
number of systems put a large language model between the scanner and the
developer to filter the noise. They all report how much noise they remove.
Almost none report how many real vulnerabilities get thrown away with it.
This project measures both.
The result
On a balanced sample of 170 findings from the OWASP Benchmark v1.2
(87 real vulnerabilities, 83 safe decoys), using Qwen2.5-Coder 7B
running locally through Ollama:
	Precision	Recall	F1	Warnings shown
Semgrep alone	0.512	1.000	0.677	170
Semgrep + LLM triage	0.602	0.678	0.638	98
44 of 83 false alarms removed — 53%
28 of 87 real vulnerabilities hidden — 32%
Precision went up. F1 went down.
The finding that matters
Broken down by vulnerability category, the benefit is roughly flat while the
cost is not:
Category	Decoys caught	Real bugs lost
SQL injection	14 of 23 (60.9%)	12 of 31 (38.7%)
Cross-site scripting	10 of 19 (52.6%)	8 of 23 (34.8%)
Path traversal	11 of 21 (52.4%)	4 of 21 (19.0%)
Command injection	8 of 16 (50.0%)	4 of 10 (40.0%)
Every category gets about the same benefit. The cost ranges from 19% to 40%.
Conclusion: apply LLM triage selectively, where its suppression rate is low —
not uniformly to every finding.
How it works
```
Java source  ->  Semgrep  ->  PostgreSQL  ->  LLM triage  ->  Dashboard
```
Scan — Semgrep with the community Java and OWASP Top Ten rulesets
Store — findings, benchmark labels and model verdicts, kept in separate tables
Triage — each finding plus its whole source file goes to a local model,
which answers real or false with a written reason
Review — a dashboard shows the finding, the AI verdict and the known
correct answer side by side
The model never sees the answer key. Labels are used only when scoring.
Everything runs locally. No API cost, and no source code leaves the machine.
Stack
Python 3.14 · FastAPI · SQLAlchemy · PostgreSQL 16 (Docker) ·
Semgrep · Ollama + qwen2.5-coder:7b · tree-sitter · WSL2 Ubuntu
Running it
Requires Docker, Python 3.12+, Semgrep and Ollama.
```bash
# database
docker start capstone-db

# model
ollama pull qwen2.5-coder:7b

# python environment
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# load data
cd backend
python load_semgrep.py <scan.json>
python load_truth.py expectedresults-1.2.csv

# run triage and score it
python run_v3.py 85
python eval_triage.py v3-7b

# dashboard
uvicorn dashboard_api:app --port 8000
```
Then open `http://localhost:8000`.
Scanning your own code
The dashboard has an upload page at `/upload`. Pick a Java file and it is
scanned and the findings displayed.
Uploaded code is only ever read by the static analyser. It is never
compiled, imported or executed. Only `.java` files are accepted, the size is
capped, the filename is stripped of any path, and each upload goes into its own
directory which is removed if the scan fails.
Uploaded code has no answer key, so it produces no accuracy figure. It is a
demonstration of the tool; all measured results come from the labelled benchmark.
Scripts
Script	What it does
`load_semgrep.py`	Normalises and imports Semgrep JSON output
`load_truth.py`	Imports the OWASP Benchmark answer key
`prompts.py`	Prompt construction, all three versions
`run_v3.py`	Balanced triage run under prompt v3
`vote_runner.py`	Self-consistency voting, three passes per finding
`eval_triage.py`	Scores a run against ground truth
`dashboard_api.py`	FastAPI app serving the dashboard
`upload_api.py`	Upload, scan and display your own code
Notes on method
Scoring. A finding counts as a match only when the file and the
vulnerability category agree. Matching on file alone inflates every number.
Prompt design mattered more than model size. The first two prompt versions
classified every finding as real and filtered nothing. Two causes: the prompt
repeated the scanner's own message, which gave away the answer, and a 20-line
code window excluded the helper methods where benchmark decoys are made safe.
Version 3 sends the whole file and requires the model to trace the flagged value
before giving a verdict.
Model confidence is unusable. The model returns a confidence of 1.00 on
nearly every answer, including wrong ones. `vote_runner.py` implements
self-consistency as an alternative signal; the threshold evaluation is not yet
complete.
Limitations
The OWASP Benchmark is synthetic. Results should not be assumed to transfer
to real code without measuring again.
170 findings, not the full corpus — inference takes about six minutes per
finding, so a full run would be roughly 140 hours.
One scanner, one model, one prompt. The numbers are a property of that
combination, not of LLM triage in general.
Academic note
This is a graduate capstone project. AI assistants were used during development
with the prior approval of the project advisor, for tooling guidance,
discussion of experimental design, drafting and debugging. All design decisions,
code, experiments and results are the author's own.
