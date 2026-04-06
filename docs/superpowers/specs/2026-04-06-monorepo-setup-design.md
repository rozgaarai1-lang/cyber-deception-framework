# Cyber Deception Framework — Monorepo Setup Design

## Overview

Monorepo for a Cyber Deception Framework with three main components: a Python FastAPI backend, a React + TypeScript frontend, and a shared ML Python package.

## Structure

```
cyber-deception-framework/
├── backend/          # FastAPI app, Poetry project
│   ├── pyproject.toml
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py          # FastAPI entrypoint
│   │   ├── routers/         # API route modules
│   │   └── core/            # Config, dependencies
│   └── tests/
├── frontend/         # React + TypeScript, Vite
│   ├── package.json
│   ├── vite.config.ts
│   ├── index.html
│   ├── src/
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   └── components/
│   └── tsconfig.json
├── ml/               # Shared ML package, Poetry project
│   ├── pyproject.toml
│   ├── ml/
│   │   ├── __init__.py
│   │   ├── models/          # Model definitions
│   │   └── utils/           # Shared ML utilities
│   └── tests/
├── CLAUDE.md
└── .gitignore
```

## Key Decisions

- **Python 3.12** target for both backend and ml packages
- **ml as path dependency**: backend's pyproject.toml references `ml = {path = "../ml", develop = true}`
- **No monorepo-level Poetry**: each Python project manages its own deps independently
- **Backend**: FastAPI on uvicorn, port 8000, with `/api` prefix for all routes
- **Frontend**: Vite dev server proxies `/api` requests to `http://localhost:8000`
- **React 18 + TypeScript** for the frontend

## Component Details

### ML Package (`/ml`)
- Poetry-managed Python package
- Exposes `ml.models` and `ml.utils` submodules
- Dependencies: numpy, scikit-learn, pydantic (baseline ML stack)
- Imported directly by the backend via path dependency

### Backend (`/backend`)
- FastAPI application with modular router structure
- Path dependency on the ml package
- Dependencies: fastapi, uvicorn, pydantic
- Test framework: pytest

### Frontend (`/frontend`)
- Vite + React 18 + TypeScript
- API proxy configured in vite.config.ts
- Minimal starter with App component and components directory
