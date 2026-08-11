# hospital-records-dataset

2,000 patient records with demographics, diagnoses, and procedures

## Quick Start

```bash
npm install && python scripts/generate.py
cp .env.example .env
# Edit .env with your credentials
npm run dev
```


## Tools

- **query** — Query records by diagnosis, age, or admission date
- **stats** — Get patient statistics and diagnosis distributions

## Docker

```bash
docker build -t hospital-records-dataset .
docker run -p 8080:8080 --env-file .env hospital-records-dataset
```

## Health Check

```bash
curl http://localhost:8080/health
```

## API

Connect via MCP protocol:
- **SSE endpoint:** `http://localhost:8080/sse`
- **Message endpoint:** `http://localhost:8080/message`

## License

MIT
