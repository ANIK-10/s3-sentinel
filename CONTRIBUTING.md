# Working on S3 Sentinel together

S3 Sentinel learns how each user of an AWS account normally uses S3 and alerts when that changes (README.md explains the models,
the console and how decisions are made). This page is for everyone who changes the code or trains models.

## Getting access
1. Send the project owner your **GitHub username**: you get an invitation to this private repository (accept it from the email or
   github.com/notifications).
2. Install **Tailscale** (tailscale.com/download), log in with any account, and accept the owner's share invitation (it comes by email).
   The owner then sends you the console's link, which contains its key: keep it to yourself, do not post it anywhere.
3. Only if the group has a shared server (docs/SERVER.md): send the owner your **SSH public key**. Make one if you have none:
   `ssh-keygen -t ed25519` (same command in Windows PowerShell, macOS and Linux; press Enter at every question), then send the one
   line in `~/.ssh/id_ed25519.pub`. Never send the file without `.pub`: that is your private key.

## Where to work
**On your own computer** (the usual way). See "On your own laptop" below, then get the datasets (see Datasets).

**On Google Colab** (no installation; good for a slow computer): open
https://colab.research.google.com/github/ANIK-10/s3-sentinel/blob/main/notebooks/train_in_colab.ipynb and follow its first
cell (a read-only GitHub token in Colab's Secrets, the datasets file in your Google Drive, then *Run all*). Results are saved to your
Drive; to change code, still use a branch and a pull request from a computer (below).

**On a shared server, if the group has one (the datasets are already there).** In VS Code, install the *Remote - SSH* extension, then
"Connect to Host" `yourname@<server name>`. In its terminal, once:
```
gh auth login                                 # your own GitHub account; choose HTTPS and "Login with a web browser"
gh repo clone ANIK-10/s3-sentinel
cd s3-sentinel && ./scripts/setup_dev.sh      # Python environment, and raw/ linked to the shared datasets
```
Start long training runs inside `tmux` (they keep running when you disconnect: `tmux new -s train`, later `tmux attach -t train`), and
start them with `nice -n 10` so the console and other people's work stay responsive.

**On your own laptop.** Python 3.11 or newer.
```
git clone https://github.com/ANIK-10/s3-sentinel.git
cd s3-sentinel
# Linux or macOS:
./scripts/setup_dev.sh
# Windows (PowerShell):
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
```
Without datasets the tests that need them are skipped, and there is nothing to train on: get them next (see Datasets).

## Every change: branch, test, pull request
```
git switch main && git pull                   # start from the latest main
git switch -c short-name-for-your-change
# ... edit ...
.venv/bin/python -m pytest -q                 # Windows: .venv\Scripts\python -m pytest -q
git add -A && git commit -m "Say what changed and why"
git push -u origin short-name-for-your-change
gh pr create --fill                           # or open the link git prints
```
GitHub runs all the tests on every pull request (the **tests** check). Merge only when it is green and someone else has read the
change. Never push straight to `main`. Small pull requests get reviewed faster.

Before you commit, run `git status` and read the list: nothing from the "never commit" list below may be in it.

## Rules that keep the results honest
* **The recommended model changes only through a merged pull request that includes its report.** `README.md` says which model is
  recommended and why; `docs/EVALUATION_PROTOCOL.md` says how a new model must be tested before it can replace it.
* **Never tune on test data.** The existing test sets have all been used: a model chosen by looking at them again would just look good
  on them. New test data is collected, kept and used **once** by one person (the owner), after the model is frozen.
* `reports_universal/FROZEN*.txt`, `F*_data_sha256.txt` and `frozen_*_source.zip` record exactly what was tested: never edit them.
  To rerun an old result, unpack its zip. Git keeps every file byte for byte on every computer (`.gitattributes`) so these
  fingerprints and the models' SHA-256 pins stay valid; do not change that file.
* Code in `lambda_fn/` and `sentinel_core/` runs inside AWS Lambda with numpy only: no scikit-learn or pandas there.
* A new feature comes with a test in `tests/`. A bug fix comes with a test that failed before the fix.

## Never commit
* AWS access keys, passwords or tokens of any kind. Nobody needs AWS keys for this project's code or tests; the tests use a fake AWS (moto).
* Datasets (`raw/`): they are too big, and some have their own licences.
* Anything trained on or written about a real AWS account (`raw_aws/`, `reports_my_account/`, `artifacts/my_account*`):
  it describes real people's behaviour.
* `webapp/.lan_key` (the console's login key), `webapp/uploads/`, `tools/`.
`.gitignore` already keeps all of these out; do not force them in with `git add -f`.

## Datasets
**From the owner's console** (with Tailscale running and the owner's laptop on): open the console link, Overview tab, **Download the
datasets** (about 18 MB). Then, in your project folder (Windows PowerShell, macOS and Linux):
```
tar -xzf $HOME/Downloads/s3sentinel-datasets.tgz      # makes raw/ ; Windows PowerShell: tar -xzf $HOME\Downloads\s3sentinel-datasets.tgz
```
To check the download first, compare its SHA-256 with the one shown above the button (`Get-FileHash file` in PowerShell, `sha256sum file`
on Linux, `shasum -a 256 file` on macOS). The datasets have their own licences (docs/DATASETS.md names the sources): they are shared inside
the group only, never publish them.

**On a shared server** they are in `/srv/s3sentinel/data`, linked into your copy as `raw/`. Everyone can read them and add new ones;
only whoever added a file can delete or replace it. When you add a dataset, write its source and licence in
`/srv/s3sentinel/data/SOURCES.md`, and add it to `configs/datasets.json` in a pull request.

## The console
`./start_console.sh` (Windows: `start_console.bat`) runs it on your own computer. The owner also runs one console for the group that only
devices in the group's Tailscale network can reach (README, "Friends anywhere: Tailscale"); its link contains the key: do not post it anywhere.
