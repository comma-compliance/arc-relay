package store

// RunBackup makes one backup now.
func (db *DB) RunBackup() { db.runBackup() }
