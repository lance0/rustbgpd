# Ansible example

Changes pairs of rustbgpd routers one at a time and undoes a change that fails.
Read [Manage pairs of routers with Ansible](../../docs/how-to/manage-with-ansible.md)
first. Needs rustbgpd 0.90.4 or newer.

The addresses and AS numbers are examples, and the policy accepts every route.
Change both before you use this outside a lab.

```bash
cp group_vars/all/vault.yml.example group_vars/all/vault.yml   # set the password
ansible-vault encrypt group_vars/all/vault.yml
ansible-playbook --ask-vault-pass --check --diff deploy.yml    # look
ansible-playbook --ask-vault-pass deploy.yml                   # change
ansible-playbook --ask-vault-pass drift.yml                    # compare
```
