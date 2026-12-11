-- Runs once, when the local container's data volume is first created.
-- iam_owner is deliberately NOT a superuser, so local runs behave like a managed database.
CREATE ROLE iam_owner LOGIN CREATEDB CREATEROLE NOSUPERUSER PASSWORD 'iam_owner_dev';
CREATE DATABASE iam_dev OWNER iam_owner;
