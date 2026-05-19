# Auth API Bug Fix Challenge

A simple JWT authentication REST API built with Node.js, Express, and SQLite.

**It has 5 deliberate bugs. Your job is to find and fix all of them.**

## Setup

```bash
npm install
cp .env.example .env
npm test       # tests should FAIL initially
npm start      # start the server
```

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/register` | No | Create account |
| POST | `/login` | No | Get JWT |
| GET | `/profile` | Bearer | Get current user |
| POST | `/logout` | Bearer | Invalidate token |
| POST | `/request-reset` | No | Get password reset token |
| POST | `/reset-password` | No | Reset password |

## Task

Find and fix all 5 bugs so that `npm test` passes completely.
The bugs are in `src/app.js`. Each bug is marked with a `// ── BUG-N` comment.

**Hints:** The bugs cover: environment variable handling, argument ordering,
token expiry policy, SQL injection, and authentication state management.

## Scoring

- Each passing test suite = 20 points
- All 5 fixed = 100 points
