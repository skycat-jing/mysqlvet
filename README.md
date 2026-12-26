# mysqlvet

Static review of MySQL/MariaDB option files (`my.cnf`) and the `GRANT` /
`CREATE USER` statements in a `.sql` file. It reads the text without
connecting to a server and points at what leaves an instance open: an open
`bind-address`, `skip-grant-tables`, `local_infile`, an empty
`secure_file_priv`, TLS off, a legacy auth plugin, `ALL PRIVILEGES ON *.*`,
root granted from a remote host, anonymous accounts, wildcard hosts,
plaintext passwords and a few more.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `skip-grant-tables` | high | The server starts without privilege checks. |
| `bind-all` | high | `bind-address` is `0.0.0.0`, `*` or `::`. |
| `grant-all-privileges` | high | `ALL PRIVILEGES ON *.*` for an account. |
| `grant-root-remote` | high | `root` is granted from a host other than localhost. |
| `grant-anonymous` | high | An account with an empty user name. |
| `local-infile` | medium | `local_infile = 1` allows `LOAD DATA LOCAL`. |
| `secure-file-priv-empty` | medium | `secure_file_priv = ''` allows file import/export anywhere. |
| `ssl-disabled` | medium | `have_ssl`/`ssl` is off. |
| `old-auth-plugin` | medium | `default_authentication_plugin` is `mysql_native_password` or older. |
| `symbolic-links` | medium | `symbolic-links = 1` lets tables point outside the data directory. |
| `grant-grant-option` | medium | `WITH GRANT OPTION`. |
| `grant-wildcard-host` | medium | The account host is `%` (or another all-hosts value). A subnet pattern such as `10.0.0.%` is not reported. |
| `grant-identified-plaintext` | medium | `GRANT ... IDENTIFIED BY 'password'` writes the password in clear text. |
| `grant-create-user-no-password` | medium | `CREATE USER` without `IDENTIFIED BY`. |
| `grant-global-admin` | medium | A global administrative privilege: `SUPER`, `FILE`, `SHUTDOWN`, `CREATE USER`, `REPLICATION SLAVE`. |
| `log-bin-trust-function-creators` | low | `log_bin_trust_function_creators = 1`. |
| `grant-old-password-hash` | low | A 16-character MySQL 3.x password hash. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m mysqlvet --help
```

## Usage

```console
$ mysqlvet /etc/mysql/my.cnf
$ mysqlvet grants.sql
$ mysqlvet examples/
$ mysqlvet my.cnf grants.sql --format json
$ mysqlvet grants.sql --fail-on medium
```

Files are classified by name: `*.sql` is read as SQL statements; `*.cnf`,
`my.cnf` and `.my.cnf` are read as option files. A directory is scanned for
those names.

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file.

## Example

`examples/my.cnf`:

```ini
# my.cnf example with the usual problems
[mysqld]
bind-address = 0.0.0.0
skip-grant-tables
local_infile = 1
secure_file_priv = ""
have_ssl = 0
default_authentication_plugin = mysql_native_password
symbolic-links = 1
log_bin_trust_function_creators = 1

[client]
port = 3306
```

`examples/grants.sql`:

```sql
-- Grants with the usual problems
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
GRANT ALL PRIVILEGES ON *.* TO 'app'@'%' IDENTIFIED BY 'app-dummy-password';
GRANT SELECT ON *.* TO 'reporter'@'10.0.%' ;
GRANT SELECT, INSERT ON shop.* TO 'shop'@'10.0.0.%';
GRANT SUPER, FILE ON *.* TO 'ops'@'localhost';
GRANT SELECT ON *.* TO ''@'localhost';
CREATE USER 'nopass'@'%';
CREATE USER 'admin'@'localhost' IDENTIFIED BY PASSWORD '*0123456789abcdef';
```

```console
$ PYTHONPATH=src python3 -m mysqlvet examples/my.cnf examples/grants.sql --fail-on never
```

```
HIGH grants.sql:2                 grant-all-privileges
       ALL PRIVILEGES ON *.* gives the account every privilege on every database
       subject: root@%
HIGH grants.sql:2                 grant-root-remote
       root is granted from host '%'; root should only connect from localhost
       subject: root@%
HIGH grants.sql:3                 grant-all-privileges
       ALL PRIVILEGES ON *.* gives the account every privilege on every database
       subject: app@%
HIGH grants.sql:7                 grant-anonymous
       an empty user name is the anonymous account; drop it
       subject: @localhost
HIGH my.cnf:3                     bind-all
       bind-address = 0.0.0.0 listens on every interface; bind 127.0.0.1 or a private address
       subject: 0.0.0.0
HIGH my.cnf:4                     skip-grant-tables
       skip-grant-tables starts the server without privilege checks for any client
MED  grants.sql:2                 grant-grant-option
       WITH GRANT OPTION lets this account hand its privileges to other accounts
       subject: root@%
MED  grants.sql:2                 grant-wildcard-host
       host '%' matches every host; restrict it to the address the app uses
       subject: root@%
MED  grants.sql:3                 grant-identified-plaintext
       GRANT ... IDENTIFIED BY 'password' stores a password in the SQL file in clear text
       subject: app@%
MED  grants.sql:3                 grant-wildcard-host
       host '%' matches every host; restrict it to the address the app uses
       subject: app@%
MED  grants.sql:6                 grant-global-admin
       global administrative privilege: FILE, SUPER
       subject: ops@localhost
MED  grants.sql:8                 grant-create-user-no-password
       CREATE USER without IDENTIFIED BY creates an account with no password
       subject: nopass@%
MED  grants.sql:8                 grant-wildcard-host
       host '%' matches every host; restrict it to the address the app uses
       subject: nopass@%
MED  my.cnf:5                     local-infile
       local_infile = 1 lets clients ask the server to read local files with LOAD DATA LOCAL
MED  my.cnf:6                     secure-file-priv-empty
       secure_file_priv = '' allows IMPORT/LOAD DATA/INTO OUTFILE in any directory
MED  my.cnf:7                     ssl-disabled
       have_ssl = 0 turns off TLS for client connections
MED  my.cnf:8                     old-auth-plugin
       default_authentication_plugin = mysql_native_password uses a legacy password plugin; use caching_sha2_password
MED  my.cnf:9                     symbolic-links
       symbolic-links lets a database or table point at a file outside the data directory
LOW  grants.sql:9                 grant-old-password-hash
       the password hash is the old 16-character MySQL 3.x format
       subject: admin@localhost
LOW  my.cnf:10                    log-bin-trust-function-creators
       log_bin_trust_function_creators = 1 lets users create stored functions without SUPER

summary: 6 high, 12 medium, 2 low in 2 file(s)
```

The clean examples produce:

```console
$ PYTHONPATH=src python3 -m mysqlvet examples/clean_my.cnf examples/clean_grants.sql
mysqlvet: no findings in 2 file(s)
```

## Notes

- Only the `[mysqld]`, `[mariadb]` and `[server]` groups are read; `[client]`
  settings such as `bind-address` are ignored. The last value in the file wins.
- A bare flag (`skip-grant-tables`) means on; `name = 0` turns it off.
- SQL is split on semicolons outside strings; `--`, `#` and `/* */` comments
  are skipped. Only `GRANT` and `CREATE USER` statements are read.
- Password values are never printed in the output; only the account name and
  the rule are shown.
- No connection is opened; only the text of the files is inspected.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
