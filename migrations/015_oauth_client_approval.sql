-- When a user first approved the client. Clients that nobody approves are
-- removed after a while; clients from before this column count as approved.
ALTER TABLE oauth_clients ADD COLUMN approved_at DATETIME;
UPDATE oauth_clients SET approved_at = created_at;
