CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(50), email VARCHAR(100), role VARCHAR(20));
CREATE TABLE documents (id INT PRIMARY KEY, owner VARCHAR(50), title VARCHAR(100), content VARCHAR(500));
CREATE TABLE preferences (username VARCHAR(50) PRIMARY KEY, sort_column VARCHAR(200));
