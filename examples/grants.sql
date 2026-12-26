-- Grants with the usual problems
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
GRANT ALL PRIVILEGES ON *.* TO 'app'@'%' IDENTIFIED BY 'app-dummy-password';
GRANT SELECT ON *.* TO 'reporter'@'10.0.%' ;
GRANT SELECT, INSERT ON shop.* TO 'shop'@'10.0.0.%';
GRANT SUPER, FILE ON *.* TO 'ops'@'localhost';
GRANT SELECT ON *.* TO ''@'localhost';
CREATE USER 'nopass'@'%';
CREATE USER 'admin'@'localhost' IDENTIFIED BY PASSWORD '*0123456789abcdef';
