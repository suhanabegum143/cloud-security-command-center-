# Upgrade safely from CSCC v3 to v4

1. Stop v3 with Ctrl+C.
2. Back up the whole v3 folder.
3. Extract v4 into a **different folder**.
4. Copy your private v3 `.env` to v4. Do not share it.
5. Copy the entire v3 `data/` folder into v4, including `command-center.sqlite` and any `-wal`/`-shm` journal files. **Do this only with both servers stopped.**
6. Start v4: `node --env-file-if-exists=.env server.mjs`
7. Log in using your same account/OTP, then use the new navigation under **Projects, Assets, Vulnerabilities, Data Sources**, etc.

If you already started v4 and created a different account, back up that new folder before copying the original database because copied data replaces accounts in the destination.
