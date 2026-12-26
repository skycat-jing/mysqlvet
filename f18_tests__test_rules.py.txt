import unittest

from mysqlvet.cnf import mysqld_options, parse_bool, parse_cnf, parse_size
from mysqlvet.rules import analyse_cnf, analyse_sql
from mysqlvet.sql import parse_create_user, parse_grant, split_statements, tokenize


class CnfParserTests(unittest.TestCase):
    def test_sections(self):
        options = parse_cnf("[client]\nport = 3306\n[mysqld]\nbind-address = 127.0.0.1\n")
        self.assertEqual([o.section for o in options], ["client", "mysqld"])
        self.assertEqual(options[1].name, "bind_address")
        self.assertEqual(options[1].value, "127.0.0.1")

    def test_comment_lines(self):
        options = parse_cnf("# comment\n; another\nport = 3306\n")
        self.assertEqual(len(options), 1)

    def test_quoted_value_keeps_hash(self):
        options = parse_cnf('[mysqld]\nsecure_file_priv = "/tmp # dir"\n')
        self.assertEqual(options[0].value, "/tmp # dir")

    def test_trailing_comment(self):
        options = parse_cnf("[mysqld]\nlocal_infile = 1 # on\n")
        self.assertEqual(options[0].value, "1")

    def test_bare_flag(self):
        options = parse_cnf("[mysqld]\nskip-grant-tables\n")
        self.assertEqual(options[0].name, "skip_grant_tables")
        self.assertEqual(options[0].value, "")

    def test_last_value_wins(self):
        options = mysqld_options(parse_cnf("[mysqld]\nbind_address = 0.0.0.0\n[client]\nport = 1\n[mysqld]\nbind_address = 127.0.0.1\n"))
        self.assertEqual(options["bind_address"].value, "127.0.0.1")

    def test_parse_bool(self):
        self.assertTrue(parse_bool("1"))
        self.assertFalse(parse_bool("OFF"))
        self.assertIsNone(parse_bool("perhaps"))

    def test_parse_size(self):
        self.assertEqual(parse_size("64M"), 64 * 1024 * 1024)
        self.assertEqual(parse_size("1024"), 1024)
        self.assertIsNone(parse_size("big"))


class CnfRuleTests(unittest.TestCase):
    def rules(self, text):
        return {f.rule for f in analyse_cnf(text)}

    def test_skip_grant_tables(self):
        self.assertIn("skip-grant-tables", self.rules("[mysqld]\nskip-grant-tables\n"))
        self.assertNotIn("skip-grant-tables", self.rules("[mysqld]\nskip-grant-tables = 0\n"))

    def test_bind_all(self):
        self.assertIn("bind-all", self.rules("[mysqld]\nbind-address = 0.0.0.0\n"))
        self.assertIn("bind-all", self.rules("[mysqld]\nbind_address = *\n"))
        self.assertNotIn("bind-all", self.rules("[mysqld]\nbind-address = 127.0.0.1\n"))

    def test_local_infile(self):
        self.assertIn("local-infile", self.rules("[mysqld]\nlocal_infile = 1\n"))
        self.assertNotIn("local-infile", self.rules("[mysqld]\nlocal_infile = 0\n"))

    def test_secure_file_priv(self):
        self.assertIn("secure-file-priv-empty", self.rules("[mysqld]\nsecure_file_priv = ''\n"))
        self.assertNotIn("secure-file-priv-empty", self.rules("[mysqld]\nsecure_file_priv = /var/lib/mysql-files\n"))

    def test_ssl_disabled(self):
        self.assertIn("ssl-disabled", self.rules("[mysqld]\nhave_ssl = 0\n"))
        self.assertNotIn("ssl-disabled", self.rules("[mysqld]\nhave_ssl = 1\n"))

    def test_old_auth_plugin(self):
        self.assertIn("old-auth-plugin", self.rules("[mysqld]\ndefault_authentication_plugin = mysql_native_password\n"))
        self.assertNotIn("old-auth-plugin", self.rules("[mysqld]\ndefault_authentication_plugin = caching_sha2_password\n"))

    def test_symbolic_links(self):
        self.assertIn("symbolic-links", self.rules("[mysqld]\nsymbolic-links = 1\n"))
        self.assertNotIn("symbolic-links", self.rules("[mysqld]\nsymbolic-links = 0\n"))

    def test_client_section_is_ignored(self):
        self.assertEqual(self.rules("[client]\nbind-address = 0.0.0.0\n"), set())


class SqlParserTests(unittest.TestCase):
    def test_split_keeps_line_numbers(self):
        statements = split_statements("-- c\nGRANT SELECT ON a.* TO 'u'@'h';\n\nGRANT SELECT ON b.* TO 'v'@'h';\n")
        self.assertEqual(len(statements), 2)
        self.assertEqual(statements[0][1], 2)
        self.assertEqual(statements[1][1], 4)

    def test_semicolon_in_string(self):
        statements = split_statements("GRANT SELECT ON a.* TO 'u'@'h' IDENTIFIED BY 'a;b';\n")
        self.assertEqual(len(statements), 1)

    def test_grant_users(self):
        grant = parse_grant("GRANT SELECT, INSERT ON shop.* TO 'a'@'10.0.0.1', 'b'@'localhost'", 1)
        self.assertEqual(grant.privileges, ["SELECT", "INSERT"])
        self.assertEqual(grant.level, "shop.*")
        self.assertEqual([u.user for u in grant.users], ["a", "b"])
        self.assertEqual(grant.users[0].host, "10.0.0.1")

    def test_grant_all_privileges(self):
        grant = parse_grant("GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION", 1)
        self.assertEqual(grant.privileges, ["ALL PRIVILEGES"])
        self.assertEqual(grant.level, "*.*")
        self.assertTrue(grant.with_grant_option)

    def test_grant_identified_by(self):
        grant = parse_grant("GRANT ALL ON *.* TO 'app'@'%' IDENTIFIED BY 'secret'", 1)
        self.assertEqual(grant.identified_by, "secret")
        self.assertFalse(grant.identified_by_hash)

    def test_grant_identified_by_password_hash(self):
        grant = parse_grant("GRANT ALL ON *.* TO 'app'@'%' IDENTIFIED BY PASSWORD '*0123456789abcdef'", 1)
        self.assertTrue(grant.identified_by_hash)
        self.assertEqual(grant.identified_by, "*0123456789abcdef")

    def test_create_user(self):
        created = parse_create_user("CREATE USER IF NOT EXISTS 'app'@'10.0.0.1' IDENTIFIED BY 'pw'", 1)
        self.assertEqual(created.users[0].user, "app")
        self.assertEqual(created.identified_by, "pw")
        self.assertFalse(created.password_missing)

    def test_create_user_no_password(self):
        created = parse_create_user("CREATE USER 'nopass'@'%'", 1)
        self.assertTrue(created.password_missing)

    def test_tokenize_backtick(self):
        tokens = tokenize("GRANT SELECT ON `my db`.* TO 'u'@'h'")
        self.assertIn("my db", [t.value for t in tokens])


class SqlRuleTests(unittest.TestCase):
    def rules(self, sql):
        return {(f.rule, f.subject) for f in analyse_sql(sql)}

    def test_all_privileges(self):
        found = self.rules("GRANT ALL PRIVILEGES ON *.* TO 'app'@'10.0.0.1';")
        self.assertIn(("grant-all-privileges", "app@10.0.0.1"), found)

    def test_all_on_one_database_is_fine(self):
        self.assertEqual(self.rules("GRANT ALL PRIVILEGES ON shop.* TO 'app'@'10.0.0.1';"), set())

    def test_root_remote(self):
        found = self.rules("GRANT SELECT ON *.* TO 'root'@'%';")
        self.assertIn(("grant-root-remote", "root@%"), found)

    def test_anonymous(self):
        found = self.rules("GRANT SELECT ON *.* TO ''@'localhost';")
        self.assertIn(("grant-anonymous", "@localhost"), found)

    def test_wildcard_host(self):
        self.assertIn(("grant-wildcard-host", "app@%"), self.rules("GRANT SELECT ON shop.* TO 'app'@'%';"))
        self.assertEqual(self.rules("GRANT SELECT ON shop.* TO 'app'@'10.0.0.5';"), set())

    def test_grant_option(self):
        found = self.rules("GRANT SELECT ON shop.* TO 'app'@'10.0.0.5' WITH GRANT OPTION;")
        self.assertIn(("grant-grant-option", "app@10.0.0.5"), found)

    def test_plaintext_password(self):
        found = self.rules("GRANT SELECT ON shop.* TO 'app'@'10.0.0.5' IDENTIFIED BY 'secret';")
        self.assertIn(("grant-identified-plaintext", "app@10.0.0.5"), found)

    def test_old_hash(self):
        found = self.rules("GRANT SELECT ON shop.* TO 'app'@'10.0.0.5' IDENTIFIED BY PASSWORD '*0123456789abcdef';")
        self.assertIn(("grant-old-password-hash", "app@10.0.0.5"), found)

    def test_global_admin(self):
        found = self.rules("GRANT SUPER, FILE ON *.* TO 'ops'@'localhost';")
        self.assertIn(("grant-global-admin", "ops@localhost"), found)

    def test_create_user_no_password(self):
        found = self.rules("CREATE USER 'nopass'@'%';")
        self.assertIn(("grant-create-user-no-password", "nopass@%"), found)

    def test_comments_are_ignored(self):
        self.assertEqual(self.rules("-- GRANT ALL ON *.* TO 'root'@'%';\n/* GRANT ALL ON *.* TO 'x'@'%'; */\n"), set())


if __name__ == "__main__":
    unittest.main()
