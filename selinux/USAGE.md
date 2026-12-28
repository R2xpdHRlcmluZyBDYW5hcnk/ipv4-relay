# SELinux for ipv4-relay

Optional policy for the packaged static binary on Debian 13 with the
`default` SELinux policy and systemd. Installing the package does not
load a policy or change enforcement. The .deb includes these files in
`/usr/share/ipv4-relay/selinux/`. For the tar archive use its `selinux/`
directory, with the service and executable installed at their packaged paths.

## Standalone installation

Use this mode only if no local policy already confines this service or labels
its proxy sysctls. Install Python 3, policycoreutils and the default policy.
First configure `/etc/ipv4-relay/config.json`. Give every interface a unique
explicit `ifname` of 1–15 ASCII letters, digits, underscores, dots or hyphens.
The names `.`, `..`, `all` and `default` are rejected. Keep the configuration
readable by the systemd dynamic user. Use a management connection that does
not depend on the relay while changing policy.

As root, in this directory, run the following in a shell with error checking.

```sh
set -eu
umask 077
work=$(mktemp -d)
python3 -I render.py /etc/ipv4-relay/config.json > "$work/ipv4_relay.cil"
semodule -X 400 -i "$work/ipv4_relay.cil"
restorecon -RF /usr/sbin/ipv4-relay /etc/ipv4-relay
```

The renderer only prints policy text. It never writes to the kernel.
IPv4 permits proxy_arp on configured ports and proxy_delay only on upstream
ports with master set to true. The separate proxy_arp_pvlan flag is excluded. The rules grant no general write access to network sysctls.
Re-run the commands after changes to the policy, interface names or roles.
Existing procfs files can retain their old labels until a reboot. Schedule
one after a policy change before relying on new permissions. Start or restart
the configured service after labeling. Verify the process domain, the labels
of the relevant interfaces and the service logs.

```sh
getenforce
ps -C ipv4-relay -o label=
ls -Z /proc/sys/net/ipv4/conf/*/proxy_arp
journalctl -b -u ipv4-relay --no-pager -n 30
```

Expect `ipv4_relay_t` on the process and `ipv4_relay_sysctl_t` on
the selected files. Keep SELinux enforcing. After replacing the binary,
check its label with `restorecon -v /usr/sbin/ipv4-relay` before a restart.

## Existing service domain

If another policy owns the service, do not install the standalone module.
Use `python3 -I render.py /etc/ipv4-relay/config.json --existing-domain TYPE`
with the actual confined process type to generate only the proxy rules.
Review and include the result once in that policy. It must already permit
access to parent directories, service configuration, sockets and the required
capabilities. Do not duplicate type definitions or procfs mappings.

## Remove the standalone policy

Stop the service first. Remove only a module you installed in standalone mode,
then restore the distribution labels before starting the service again.

```sh
systemctl stop ipv4-relay
semodule -X 400 -r ipv4_relay
restorecon -RF /usr/sbin/ipv4-relay /etc/ipv4-relay
```

Reboot to discard cached procfs labels. Uninstalling the .deb does not remove
an administrator-installed module.
