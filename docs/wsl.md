# Running in WSL

HaveIBeenArtexed runs in WSL (Windows Subsystem for Linux) as on any Linux. This page covers what
differs: Windows paths, keys, and which machine the server check looks at.

## Install

```sh
sudo apt update && sudo apt install -y pipx
pipx ensurepath          # then open a new terminal
pipx install haveibeenartexed
```

From a checkout, to run the latest code:

```sh
git clone https://github.com/ferlosec/haveibeenartexed
cd haveibeenartexed
pipx install --force .
```

`git pull && pipx install --force .` in the same folder updates it.

## Windows paths

Windows drives are mounted under `/mnt`: `C:\` is `/mnt/c`, `D:\` is `/mnt/d`.

- **At the `log>` prompt, paste the Windows path as is.** `C:\inetpub\logs\LogFiles\W3SVC1` is read
  as `/mnt/c/inetpub/logs/LogFiles/W3SVC1`. Quotes and a leading `-f` are tolerated.
- **On the command line, quote it** so the shell keeps the backslashes, or use the `/mnt` form:

```sh
haveibeenartexed -f "C:\inetpub\logs\LogFiles\W3SVC1"
haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1
haveibeenartexed -f "/mnt/c/Web Logs/u_ex261210.log"
```

- `~` is your WSL home, not your Windows profile: `~/u_ex261210.log` is
  `/home/<you>/u_ex261210.log`. Your Windows downloads are under `/mnt/c/Users/<you>/Downloads/`.
- Reading from `/mnt/c` is slower than from the Linux file system. For a large log set, copy it
  first: `cp -r /mnt/c/inetpub/logs/LogFiles/W3SVC1 ~/w3svc1`.

## Keys

Keys set with `setx` on Windows are not visible in WSL. Set them in WSL:

```sh
echo 'export ABUSECH_AUTH_KEY="..."' >> ~/.bashrc
echo 'export SHODAN_API_KEY="..."' >> ~/.bashrc
source ~/.bashrc
```

or in `~/.config/haveibeenartexed/config.toml` under `[keys]`. To share one set of keys between
Windows and WSL, add the variables to `WSLENV` on Windows.

## The server check

`--server` and option 4 look at the machine they run on, which in WSL is the Linux system. To
check a Windows IIS server:

- run HaveIBeenArtexed on Windows itself, as an administrator, for the live checks (listening
  ports, outbound connections, `w3wp.exe` process lineage); or
- point `--root` at the drive from WSL, for the files, hashes and logs only:

```sh
haveibeenartexed --server --root /mnt/c
```

A mounted image of another server works the same way: `--root /mnt/e`.

## Exports

`e` in the menu saves into a new `haveibeenartexed-<date>-<time>/` folder in the current
directory and prints absolute paths. From Windows, open `\\wsl$\<distribution>\home\<you>\...`,
or run the tool from a `/mnt/c/...` folder to save the reports on the Windows side.
