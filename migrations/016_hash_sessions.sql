-- Session ids are stored as hashes from here on. Rows with the ids themselves
-- can no longer be used, so remove them; everybody signs in again once.
DELETE FROM sessions;
