EXAM GENERATOR WITH TEACHER ACCOUNTS (LOCAL PROTOTYPE)
=======================================================

This is a local prototype. It is not on the internet yet. It runs only on this computer.

WHAT IT DOES
- Each teacher creates an account with an email address and a password.
- A teacher logs in and sees only their own saved exams. No teacher can see another teacher's exams.
- The exam generator page is the same as version 15: same header, figures, integration situation,
  flip note and one-page print layout. The only additions are the login screen and the
  "my saved exams" list (open, delete). A new "save this exam" button sits next to "regenerate".

HOW TO RUN
1. Install Node.js (version 18 or newer). Node.js is free.
2. Open a terminal in this folder.
3. Type:   node server.js
4. Open a web browser and go to:   http://localhost:8787
5. To stop the server, go back to the terminal and press Ctrl+C.

WHAT IS STORED, AND WHERE
- One file: data/db.json, inside this folder. It is created the first time someone signs up.
  It holds:
  - each account's email address and a scrambled form of the password (never the password itself),
  - login sessions (only a scrambled form of the session token),
  - each saved exam: its title, the form settings and the exam text.
- The Gemini API key is NOT stored on the server. It stays in the browser, in the same place the
  version 15 app used. Anyone using the same browser shares that key.
- Saved exams are written to the file in one safe step, so a power cut should not leave a broken file.
  Keep a copy of data/db.json if the exams matter to you.

WHAT IS NOT DONE YET
- No email confirmation when an account is created.
- No password reset. If a teacher forgets the password, the account cannot be recovered yet.
- No hosting on the internet. No secure (HTTPS) connection.
- No account deletion, no export of saved exams, and no sharing between teachers.
- Passwords need at least 8 characters. Too many wrong passwords for one email in 15 minutes
  blocks that email for the rest of the window.

LOCAL ONLY
The server listens only on this computer (127.0.0.1). Other computers on the same network cannot
reach it.

FILES IN THIS FOLDER
- server.js        the server (uses only parts of Node.js that come with it, no extra packages)
- index.html       the exam generator page with the login screen and the saved exams list
- base-v15.html    untouched copy of version 15, kept for reference
- data/db.json     created on first sign-up (accounts and saved exams)
