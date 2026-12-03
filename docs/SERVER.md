# The shared server: one machine where the group trains and runs the console

What you get: one Linux machine in the cloud that holds the datasets and keeps running when your laptop is off. Everyone has their
own login and their own copy of the code. Only devices in your Tailscale network can reach it, so nothing about the project is
on the open internet. The code itself lives on GitHub (CONTRIBUTING.md). Everything below is done once, by the owner.

## 1. Rent the machine
Any provider works: Azure through the GitHub Student Developer Pack (education.github.com/pack), AWS, or another one. Choose:
* **Ubuntu Server 24.04 LTS** (the scripts need Python 3.11 or newer, which 24.04 has);
* **2 vCPUs and 8 GB of memory** to start, and a 30 GB disk. No GPU: training is scikit-learn on the CPU. If a training run is
  killed for lack of memory (`sudo dmesg | grep -i "out of memory"`), resize the machine;
* login with an **SSH key** (not a password), and inbound traffic allowed on **SSH (port 22) only**.
* Turn on the provider's **auto-shutdown**, or stop the machine when nobody uses it: a stopped machine costs only its disk.
Never put AWS keys on this machine: nothing here needs them.

## 2. First login and setup
From your laptop: `ssh <user>@<the machine's public address>` (the provider shows both). Then on the server:
```
sudo apt-get update && sudo apt-get install -y gh git
gh auth login                                   # GitHub.com, HTTPS, "Login with a web browser": open the link on your laptop
gh repo clone ANIK-10/s3-sentinel
cd s3-sentinel
sudo ./scripts/setup_server.sh                  # Python, tools, the group "s3sentinel", the shared folder /srv/s3sentinel/data
./scripts/setup_dev.sh                          # this copy's Python environment
exit                                            # log out and in again so the new group counts
```

## 3. Tailscale: a private network for the group
On the server:
```
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up                               # open the link it prints, log in to your Tailscale account
tailscale ip -4                                 # 100.x.y.z: the server's address inside your Tailscale network
```
Install Tailscale on your laptop too (tailscale.com/download) and log in to the same account. From now on, connect with
`ssh <user>@<the server's Tailscale name>` (shown in the Tailscale admin console, Machines).
Friends: in the admin console, either **share the server** with them (Machines, the server's "..." menu, Share: they see only that
machine) or invite them as users (Users, Invite). Check tailscale.com/pricing for how many users the free plan allows.
Once SSH through Tailscale works for you, you may close port 22 to the internet in the provider's firewall. Test first: if Tailscale
is not working when you close it, you need the provider's web console to get back in.

## 4. Copy the datasets
Everything in `raw` except `_dl` (that folder only holds the original downloads; the extracted data is about 180 MB). In the project
folder on your laptop (the same commands work in Windows PowerShell, macOS and Linux):
```
tar -czf raw.tgz --exclude=raw/_dl raw
scp raw.tgz <user>@<server>:/tmp/
```
On the server:
```
tar -xzf /tmp/raw.tgz --strip-components=1 -C /srv/s3sentinel/data && rm /tmp/raw.tgz
```
Then, write where each dataset came from and its licence in `/srv/s3sentinel/data/SOURCES.md` (docs/DATASETS.md has
the details). Every copy of the project on the server links `raw/` to this folder (`setup_dev.sh` does it).

## 5. Add a friend
1. Invite their GitHub username to the repository: github.com/ANIK-10/s3-sentinel, Settings, Collaborators, Add people.
2. On the server, with the one-line SSH public key they sent you (the `.pub` file):
   `sudo ./scripts/add_friend.sh <username> "ssh-ed25519 AAAA... their-laptop"`
3. Share the server with them in Tailscale (step 3) and send them CONTRIBUTING.md.
They get their own home folder, can read and add datasets, and cannot use sudo. To remove someone: `sudo deluser --remove-home <username>`,
remove them from the repository's collaborators and from Tailscale, and delete `webapp/.lan_key` to change the console's key.

## 6. The console for everyone (optional)
Keep one copy of the project just for the console, always on `main`:
```
gh repo clone ANIK-10/s3-sentinel ~/console && cd ~/console && ./scripts/setup_dev.sh
sudo ./scripts/setup_server.sh --console        # a service that starts again after every reboot
journalctl -u s3sentinel-console -n 20 --no-pager    # shows the link with the key
```
It listens only on the server's Tailscale address, so only your Tailscale network can reach it, and the key is still needed. Send the
link only to the group. To update it: `cd ~/console && git pull && sudo systemctl restart s3sentinel-console`.
On Linux, **Delete** in the Reports tab moves a report into `webapp/deleted_reports/` of that copy (there is no Recycle Bin);
move it back from there to restore it.

## Costs and safety, in short
* The datasets also stay on your laptop, so losing the server loses no data; code is on GitHub.
* Each person logs in with their own key; removing one person does not affect the others.
* Nothing on the server talks to AWS. When the project is pointed at a real AWS account later (README, "Steps"), that is done from the
  owner's laptop with a read-only login, never from this machine.
