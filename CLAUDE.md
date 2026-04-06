# Cyber Deception Framework

## Project Architecture

Monorepo with three main components:

### `/backend` — FastAPI Backend
- **Stack**: Python 3.12, FastAPI, uvicorn
- **Package manager**: Poetry
- **Entry point**: `app/main.py` — creates the FastAPI app and mounts routers
- **Structure**:
  - `app/routers/` — API route modules (all routes prefixed with `/api`)
  - `app/core/` — configuration and shared dependencies
  - `tests/` — pytest test suite
- **Run**: `cd backend && poetry run uvicorn app.main:app --reload --port 8000`
- **Test**: `cd backend && poetry run pytest`

### `/frontend` — React Frontend
- **Stack**: React 18, TypeScript, Vite
- **Entry point**: `src/main.tsx`
- **Dev proxy**: Vite proxies `/api/*` requests to `http://localhost:8000`
- **Run**: `cd frontend && npm run dev`
- **Build**: `cd frontend && npm run build`

### `/ml` — Shared ML Package
- **Stack**: Python 3.12, scikit-learn, numpy, pydantic
- **Package manager**: Poetry
- **Structure**:
  - `ml/models/` — model definitions
  - `ml/utils/` — shared ML utilities
  - `tests/` — pytest test suite
- **Usage**: imported by the backend as a Poetry path dependency (`ml = {path = "../ml", develop = true}`)
- **Test**: `cd ml && poetry run pytest`

## Dependency Graph

```
frontend  -->  /api proxy  -->  backend  -->  ml (path dependency)
```

## Development Setup

1. Install Python 3.12 and Poetry
2. Install Node.js (LTS)
3. Backend: `cd backend && poetry install`
4. Frontend: `cd frontend && npm install`
5. ML: `cd ml && poetry install`

## Conventions

- All backend API routes use the `/api` prefix
- Python code uses pydantic models for data validation
- Frontend uses TypeScript strict mode
