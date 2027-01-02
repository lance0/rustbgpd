# Manage pairs of routers with Ansible

> **Document class: CURRENT.**

Keep the config of your route servers or route reflectors in Git and change one
router of a pair at a time. The playbook checks each router after its change,
undoes a change that fails, and then stops.

The files are in [`examples/ansible/`](../../examples/ansible/README.md):

| File | Purpose |
|---|---|
| `inventory.yml` | Routers, partners and neighbors |
| `group_vars/all/vars.yml` | Wait times and limits |
| `group_vars/all/vault.yml` | Passwords, encrypted (you create it) |
| `templates/*.toml.j2` | One config template for each kind of router |
| `deploy.yml`, `tasks/` | The rollout |
| `drift.yml` | Compares the routers with Git |

## Before you start

- Install ansible-core 2.19 or newer on your own machine.
- Every router needs Python 3, systemd and rustbgpd 0.90.4 or newer from the
  [package](deployment.md), with the daemon running. The playbook does not
  install or upgrade rustbgpd.
- Log in as a user that can become root. Add `--ask-become-pass` to the commands
  below if sudo asks for a password.
- Both routers of a pair must have the same neighbors, and every neighbor needs
  a session to both. Otherwise it has no routes while its only router changes.

## Set it up

1. Copy `examples/ansible/` to your own repository.
2. Edit `inventory.yml`. For each router, `rustbgpd_partner` names the other
   one of the pair.
3. Edit the templates. The example policy accepts every route. Replace it with
   your filters, for example from the
   [route server guide](../cookbook/route-server.md).
4. Create the password file and encrypt it:

   ```bash
   cp group_vars/all/vault.yml.example group_vars/all/vault.yml
   $EDITOR group_vars/all/vault.yml
   ansible-vault encrypt group_vars/all/vault.yml
   ```

For a router that already runs, make the template match its present config
first. `rbgp config effective` prints that config without the passwords.

## Look at the change

```bash
ansible-playbook --ask-vault-pass --check --diff deploy.yml
```

This checks the new config on every router and prints what would change. It
does not touch the running daemon or its config file. It writes the new config
to `/run/rustbgpd-ansible` and removes it at the end. Passwords are not printed.

The first line for each router is the action:

| Action | What the rollout does |
|---|---|
| `none` | Nothing |
| `apply` | Applies the change with a timer. The daemon undoes it by itself unless the playbook confirms it |
| `reload` | Replaces the config file and runs `rbgp reload`. Used for changes that `apply` refuses, such as a neighbor and a policy together, and when only the file differs |
| `restart` | Replaces the config file and restarts the daemon |

Also look for `session reset` in the output: those sessions go down for a moment.
The [reload matrix](../reference/reload-matrix.md) lists every setting.

## Roll it out

```bash
ansible-playbook --ask-vault-pass deploy.yml
```

The playbook plans all routers again first. If one config is wrong or one router
cannot be reached, it stops and changes nothing. Then, for one router at a time:

1. It checks that the partner has every session that this router has now, and
   at least 90% of its routes.
2. It makes the change.
3. It waits up to two minutes until the sessions and at least 90% of the routes
   are back.
4. It checks that the daemon runs the new config, and confirms the change.

Before it changes a router, it stops if the router's config file differs from
both the running daemon and the new config. That file is not the running
config, so it cannot be used for rollback. Reconcile the file on that router by
hand before you run the playbook again. If the config file already equals the
new config from an interrupted run, the previous file
`/etc/rustbgpd/config.toml.before-ansible` is kept.

If the config file already equals the new config and the daemon needs a reload
or restart, the playbook requires the retained `.before-ansible` file to match
the running daemon and stops if it is missing or stale.

If step 2, 3 or 4 fails, the playbook tries to undo the change and stops
before the next router. For `apply`, it checks for `aborted` or `auto_reverted`
with its own confirmation ID before it reports that the change was undone.
A healthy session alone cannot tell you which config is running.

A neighbor that was already down does not stop the rollout. For a change that
rejects many routes on purpose, lower the limit for one run:
`-e rustbgpd_min_routes_percent=50`.

A restart needs your permission each time:

```bash
ansible-playbook --ask-vault-pass deploy.yml -e rustbgpd_allow_restart=true
```

To give one router more time before its partner follows, run
`--limit rs1` first and `--limit rs2` later. For planned work on a router, see
[maintenance of a pair](../cookbook/paired-route-servers.md#maintenance-window-flow).

## If the run is cut off

If Ansible is killed or loses the router in the middle of a change, no other
router is changed. What happens on that router depends on the action:

- `apply`: the daemon goes back to the previous config when the timer ends
  (five minutes), or when it restarts.
- `reload` or `restart`: nothing is undone. The new config file can be in place.
  The previous one is `/etc/rustbgpd/config.toml.before-ansible`.

The lock, `/run/rustbgpd-ansible`, also stays, and the next run fails at
`Take the lock`. A run for the partner stops too. Then:

1. Make sure that no other run is active.
2. On the router, check `rbgp config status`, `rbgp health` and `rbgp neighbor`.
   Wait while a change is `pending`. After `abort_failed` or
   `auto_revert_failed`, follow the advice in the status text. Either retry
   `rbgp config abort ID` or confirm the change to keep it, or, if it asks for
   supervised recovery, let the daemon restart: a retry doesn't help then
   (see [Settlement watchdog](settlement-watchdog.md)). The timer tries the
   rollback once. If the status is `none` with a confirmation ID, restart the
   daemon to restore the earlier config. Resolve these states before you run
   the playbook again.
3. Remove the lock: `sudo rm -r /run/rustbgpd-ansible`. A reboot removes it too.
4. Run the playbook again. It compares both the daemon and the config file with
   Git, so it also repairs a half-finished change.

If the undo itself fails, the last failed task shows where. Repair that router
by hand before you run the playbook again.

## Find manual changes

```bash
ansible-playbook --ask-vault-pass drift.yml
```

This changes nothing and fails for each router whose daemon or config file
differs from Git. Run it from a timer to hear about manual changes.

## What it does not check

- It counts routes. It does not compare them, and it does not test forwarding.
  After a policy change, look at one neighbor with
  `rbgp rib advertised <neighbor>`.
- It does not know when a neighbor has finished sending. The 90% limit is the
  only sign that routes are back.
- The daemon rewrites its config file without comments. Keep comments in the
  templates.
- The config file, `config.toml.before-ansible` and the daemon's history in
  `/var/lib/rustbgpd` contain passwords. Only the daemon's user and root can
  read them.
