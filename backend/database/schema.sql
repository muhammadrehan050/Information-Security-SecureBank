USE securebank;

CREATE TABLE IF NOT EXISTS users (
    id CHAR(64) PRIMARY KEY,
    email VARCHAR(150) NOT NULL UNIQUE,
    name TEXT NOT NULL,
    pass VARCHAR(255) NOT NULL,
    role ENUM('CUSTOMER','BANK_STAFF','ADMIN')
        NOT NULL DEFAULT 'CUSTOMER',
    otp BOOLEAN NOT NULL DEFAULT FALSE,
    active BOOLEAN NOT NULL DEFAULT TRUE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS accounts (
    id CHAR(64) PRIMARY KEY,
    owner CHAR(64) NOT NULL,
    lookup CHAR(64) NOT NULL UNIQUE,
    details TEXT NOT NULL,
    balance BIGINT NOT NULL DEFAULT 0,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    CHECK (balance >= 0),
    FOREIGN KEY (owner) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS transfers (
    id CHAR(64) PRIMARY KEY,
    sender CHAR(64) NOT NULL,
    receiver CHAR(64) NOT NULL,
    details TEXT NOT NULL,
    created VARCHAR(40) NOT NULL,
    request_id VARCHAR(80) NOT NULL UNIQUE,
    FOREIGN KEY (sender) REFERENCES accounts(id),
    FOREIGN KEY (receiver) REFERENCES accounts(id),
    CHECK (sender <> receiver)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sessions (
    id CHAR(64) PRIMARY KEY,
    owner CHAR(64) NOT NULL,
    expires BIGINT NOT NULL,
    FOREIGN KEY (owner) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS challenges (
    id CHAR(64) PRIMARY KEY,
    owner CHAR(64) NOT NULL,
    code CHAR(64) NOT NULL,
    purpose ENUM('LOGIN','TRANSFER') NOT NULL,
    payload TEXT,
    expires BIGINT NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (owner) REFERENCES users(id),
    CHECK (attempts >= 0)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit (
    seq BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor CHAR(64),
    action VARCHAR(100) NOT NULL,
    details TEXT NOT NULL,
    created VARCHAR(40) NOT NULL,
    prev CHAR(64) NOT NULL,
    digest CHAR(64) NOT NULL
) ENGINE=InnoDB;

CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit
FOR EACH ROW
SIGNAL SQLSTATE '45000'
SET MESSAGE_TEXT = 'Audit records cannot be modified';

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit
FOR EACH ROW
SIGNAL SQLSTATE '45000'
SET MESSAGE_TEXT = 'Audit records cannot be deleted';

CREATE TABLE IF NOT EXISTS beneficiaries (
    id CHAR(64) PRIMARY KEY,
    owner CHAR(64) NOT NULL,
    details TEXT NOT NULL,
    FOREIGN KEY (owner) REFERENCES users(id),
    INDEX (owner)
) ENGINE=InnoDB;
