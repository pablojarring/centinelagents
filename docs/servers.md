# Servers, containers and networks

```bash
 A server, with the code it runs, and another one on the same network
centinel inspect ssh://audit@web1/srv/app ssh://audit@db1

 This machine and its containers
centinel inspect local

 A container and its code
centinel inspect docker://api/app

 Only the TLS of an address: version and post-quantum key exchange
centinel inspect tls://example.com:443

 Code and production together
centinel audit . --system ssh://audit@web1 --system ssh://audit@db1
```

It reviews accounts, `sudo`, SSH, pending updates, firewall, permissions, open ports, web server, database and Docker configuration, and what each container could do if it were compromised. With all of that, plus Compose, Kubernetes and Terraform, it draws the network and the paths an attacker would have:

```
outside →[port 8088] web →[network default] worker →[container engine socket] machine web1 →[same private network] machine db1
```

`--connect` also connects to the ports that the machines you name say they have open, to see which are reachable from where you are.

## Safe access

- **Fixed list:** only the commands shown by `centinel access` can be run. They only read, and neither the LLM nor the analyzed code can add others.
- **The LLM does not touch the server:** it works on a copy in memory, without secrets.
- **Secrets are not opened:** `/etc/shadow`, private keys, `.env`, cloud credentials and similar files are skipped, also through links. Of a container's environment variables, only the names are kept.
- **Your SSH, with strict checking:** it uses your keys and your `~/.ssh/config`. A server whose key you have not accepted before is rejected. It never asks for or stores passwords.
- **Without root:** `--sudo` is optional and `centinel access --user NAME` prints a policy with just the commands it needs. What could not be read appears in the report as not checked.
- **Everything is recorded** in `access-log.json`.

Belonging to the `docker` group is equivalent to being root: give that access knowingly, even to this tool.
