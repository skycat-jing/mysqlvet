-- A my.cnf and grants that follow the checklist
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'10.0.0.5';
GRANT SELECT ON shop.* TO 'reporter'@'10.0.0.6';
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'monitor'@'127.0.0.1';
CREATE USER 'shop'@'10.0.0.5' IDENTIFIED BY 'a-long-dummy-password-1';
