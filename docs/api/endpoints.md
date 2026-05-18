# API Reference

> Base URL: `http://localhost:8000/api/v1` (development) or `https://your-domain.com/api/v1` (production)

## Standard Response Envelope

All endpoints return a consistent JSON envelope:

### Success Response

```json
{
  "success": true,
  "data": { ... },
  "error": null,
  "error_code": null
}
```

### Error Response

```json
{
  "success": false,
  "data": null,
  "error": "Human-readable error message",
  "error_code": "ERROR_CODE"
}
```

### Paginated Response

```json
{
  "success": true,
  "data": [ ... ],
  "total": 100,
  "page": 1,
  "page_size": 20,
  "total_pages": 5
}
```

---

## System Endpoints

### `GET /api/v1/health`

Health check endpoint for monitoring and orchestration.

**Response:**
```json
{
  "status": "healthy",
  "version": "1.0.0",
  "uptime_seconds": 1234.56,
  "environment": "development"
}
```

### `GET /api/v1/`

Root information endpoint.

**Response:**
```json
{
  "name": "PhishGuard Analyzer",
  "version": "1.0.0",
  "docs": "/docs"
}
```

---

## Analysis Endpoints

### `POST /api/v1/analyses/upload`

Upload an email file (.eml or .txt) for full analysis.

**Request:** `multipart/form-data`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `file` | File | Yes | Email file (.eml or .txt). Max 10MB. |

**Response (201):**
```json
{
  "success": true,
  "data": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "completed",
    "message": "Email analysis completed"
  }
}
```

**Errors:**
| Status | Error Code | Description |
|--------|-----------|-------------|
| 400 | `INVALID_FILE_EXTENSION` | File must be .eml or .txt |
| 400 | `FILE_TOO_LARGE` | File exceeds 10MB limit |
| 400 | `INVALID_ENCODING` | File has unsupported encoding |
| 400 | `SUSPICIOUS_CONTENT` | File contains suspicious patterns |
| 429 | `RATE_LIMIT_EXCEEDED` | Too many requests |

---

### `POST /api/v1/analyses/headers`

Paste raw email headers for analysis.

**Request:** `application/x-www-form-urlencoded`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `raw_headers` | String | Yes | Raw email headers (RFC 5322 format) |

**Response (201):**
```json
{
  "success": true,
  "data": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "completed",
    "message": "Header analysis completed"
  }
}
```

---

### `POST /api/v1/analyses/text`

Analyze plain text content for suspicious URLs.

**Request:** `application/x-www-form-urlencoded`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `text` | String | Yes | Text content to analyze (max 50,000 characters) |

**Response (201):**
```json
{
  "success": true,
  "data": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "completed",
    "message": "Text analysis completed"
  }
}
```

---

### `GET /api/v1/analyses/{analysis_id}`

Get detailed analysis results including all findings, URLs, DNS validations, threat intelligence, and email headers.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `analysis_id` | UUID | Path | Analysis ID |

**Response:**
```json
{
  "success": true,
  "data": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "completed",
    "source_type": "eml",
    "original_filename": "phishing.eml",
    "risk_score": 85.5,
    "risk_level": "high",
    "confidence_score": 0.88,
    "summary": {
      "risk_score": 85.5,
      "risk_level": "high",
      "confidence_score": 0.88,
      "score_breakdown": [
        {
          "finding_type": "dmarc_fail",
          "title": "DMARC Authentication Failed",
          "severity": "high",
          "weight": 30.0,
          "impact": 30.0,
          "confidence": 0.9
        }
      ],
      "total_findings": 5
    },
    "error_message": null,
    "created_at": "2026-05-11T12:00:00Z",
    "completed_at": "2026-05-11T12:00:01.234Z",
    "analysis_duration_ms": 1234,
    "findings": [
      {
        "id": "uuid",
        "category": "header",
        "finding_type": "dmarc_fail",
        "severity": "high",
        "title": "DMARC Authentication Failed",
        "description": "Email failed DMARC authentication check",
        "detail": { "raw": "dmarc=fail; header.from=example.com" },
        "recommendation": "Verify the sender's identity through a secondary channel",
        "score_impact": 30.0,
        "is_ioc": false,
        "created_at": "2026-05-11T12:00:01Z"
      }
    ],
    "urls": [
      {
        "id": "uuid",
        "original_url": "http://phishing.example.com/login",
        "normalized_url": "http://phishing.example.com/login",
        "domain": "phishing.example.com",
        "tld": "com",
        "registered_domain": "example.com",
        "is_suspicious": true,
        "risk_score": 65.0,
        "risk_factors": ["suspicious_tld", "typosquatting_detected"],
        "redirect_chain": null,
        "resolved_ip": "192.0.2.1",
        "is_shortened": false,
        "has_punycode": false,
        "has_homoglyph": false,
        "is_typosquatted": true,
        "threat_type": "phishing",
        "isioc": true
      }
    ],
    "dns_validations": [
      {
        "id": "uuid",
        "record_type": "SPF",
        "domain": "example.com",
        "selector": null,
        "status": "pass",
        "raw_records": ["v=spf1 include:_spf.google.com ~all"],
        "parsed_result": {
          "mechanisms": ["include:_spf.google.com", "~all"],
          "all_mechanism": "softfail"
        },
        "is_valid": true,
        "warnings": [],
        "errors": [],
        "response_time_ms": 45,
        "detail": null
      }
    ],
    "threat_intel": [
      {
        "id": "uuid",
        "source": "virustotal",
        "indicator_type": "domain",
        "indicator": "phishing.example.com",
        "is_malicious": true,
        "confidence": 0.85,
        "severity": "high",
        "raw_response": { ... },
        "normalized_data": { ... },
        "error": null,
        "response_time_ms": 320
      }
    ],
    "email_headers": [
      {
        "id": "uuid",
        "header_name": "from",
        "header_value": "<attacker@phishing.com>",
        "decoded_value": null,
        "is_suspicious": true,
        "anomalies": ["dmarc_fail"],
        "analysis_result": null
      }
    ]
  }
}
```

---

### `GET /api/v1/analyses/`

List analyses with pagination and optional status filtering.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | Integer | 1 | Page number |
| `page_size` | Integer | 20 | Items per page (max 100) |
| `status` | String | — | Filter by status: `pending`, `processing`, `completed`, `failed` |

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": "550e8400-...",
      "status": "completed",
      "source_type": "eml",
      "original_filename": "phishing.eml",
      "risk_score": 85.5,
      "risk_level": "high",
      "created_at": "2026-05-11T12:00:00Z",
      "summary": { ... }
    }
  ],
  "total": 42,
  "page": 1,
  "page_size": 20,
  "total_pages": 3
}
```

---

### `DELETE /api/v1/analyses/{analysis_id}`

Soft-delete an analysis. The record is marked as deleted but remains in the database.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `analysis_id` | UUID | Path | Analysis ID |

**Response:**
```json
{
  "success": true,
  "data": null,
  "message": "Analysis deleted successfully"
}
```

---

### `GET /api/v1/analyses/{analysis_id}/report`

Download a full analysis report as a JSON file attachment.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `analysis_id` | UUID | Path | Analysis ID |

**Response:** JSON file download with `Content-Disposition: attachment; filename="phishguard-report-{id}.json"`

```json
{
  "analysis": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "status": "completed",
    "source_type": "eml",
    "original_filename": "phishing.eml",
    "risk_score": 85.5,
    "risk_level": "high",
    "confidence_score": 0.88,
    "summary": { ... },
    "created_at": "2026-05-11T12:00:00Z",
    "completed_at": "2026-05-11T12:00:01.234Z"
  },
  "findings": [ ... ],
  "urls": [ ... ],
  "dns_validations": [ ... ],
  "threat_intel": [ ... ],
  "email_headers": [ ... ]
}
```

**Errors:**

| Status | Error Code | Description |
|--------|-----------|-------------|
| 404 | `NOT_FOUND` | Analysis not found |

---

## Findings Endpoints

### `GET /api/v1/findings/feedback/provider-stats`

Aggregate feedback statistics grouped by detection provider/source.

**Response:**
```json
{
  "success": true,
  "data": {
    "providers": [
      {
        "source": "virustotal",
        "total": 42,
        "positive": 38,
        "accuracy_pct": 90.5
      }
    ]
  }
}
```

---

### `POST /api/v1/findings/{finding_id}/feedback`

Submit or update feedback on a specific finding.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `finding_id` | UUID | Path | Finding ID |

**Request:** `application/json`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `is_positive` | Boolean | Yes | Whether the finding was accurate |

**Response:**
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "is_positive": true,
    "created_at": "2026-05-11T12:00:00Z"
  }
}
```

**Errors:**

| Status | Error Code | Description |
|--------|-----------|-------------|
| 404 | `NOT_FOUND` | Finding not found |

---

## Sender Endpoints

### `GET /api/v1/senders/reputation/{email}`

Check the reputation of a sender email address.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `email` | String | Path | Sender email address |

**Response:**
```json
{
  "success": true,
  "data": {
    "email": "sender@example.com",
    "domain": "example.com",
    "display_name": "Sender Name",
    "is_known": true,
    "is_verified": true,
    "is_blocked": false,
    "blocked_pattern": null,
    "domain_reputation": {
      "domain": "example.com",
      "category": "known_good",
      "reputation_score": 85.0,
      "total_emails": 150,
      "malicious_count": 0
    },
    "history": [
      {
        "sender_email": "sender@example.com",
        "verdict": "safe",
        "analyzed_at": "2026-05-10T12:00:00Z",
        "risk_score": 2.0
      }
    ],
    "sender_analysis": {
      "is_impersonation": false,
      "is_typosquatted": false,
      "impersonated_brand": null,
      "domain_age_days": 365
    }
  }
}
```

---

### `POST /api/v1/senders/known`

Add a known (trusted) sender.

**Request:** `application/json`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `email` | String | Yes | Sender email address |
| `display_name` | String | No | Friendly display name |
| `notes` | String | No | Optional notes |

**Response (201):**
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "email": "trusted@example.com",
    "display_name": "Trusted Sender",
    "domain": "example.com",
    "source": "manual",
    "is_verified": false,
    "notes": "Approved vendor contact",
    "confirmed_at": null,
    "created_at": "2026-05-11T12:00:00Z"
  }
}
```

---

### `GET /api/v1/senders/known`

List known senders with optional search.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | Integer | 1 | Page number |
| `page_size` | Integer | 20 | Items per page (max 100) |
| `search` | String | — | Search by email or display name |

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "email": "trusted@example.com",
      "display_name": "Trusted Sender",
      "domain": "example.com",
      "source": "manual",
      "is_verified": true,
      "notes": null,
      "confirmed_at": "2026-05-11T12:00:00Z",
      "created_at": "2026-05-11T12:00:00Z"
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 20,
  "total_pages": 1
}
```

---

### `DELETE /api/v1/senders/known/{sender_id}`

Remove a known sender.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `sender_id` | String | Path | Known sender ID |

**Response:**
```json
{
  "success": true,
  "data": null,
  "message": "Known sender removed"
}
```

---

### `POST /api/v1/senders/known/{sender_id}/confirm`

Confirm/verify a known sender.

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `sender_id` | String | Path | Known sender ID |

**Response:**
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "email": "trusted@example.com",
    "display_name": "Trusted Sender",
    "domain": "example.com",
    "source": "manual",
    "is_verified": true,
    "notes": null,
    "confirmed_at": "2026-05-11T12:00:00Z",
    "created_at": "2026-05-11T12:00:00Z"
  }
}
```

---

### `POST /api/v1/senders/blocked`

Add a blocked sender.

**Request:** `application/json`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `email` | String | No | Email address to block (for `exact` pattern) |
| `domain` | String | No | Domain to block (for `domain` pattern) |
| `pattern_type` | String | Yes | Pattern type: `exact`, `domain`, or `wildcard` |
| `reason` | String | No | Reason for blocking |
| `source` | String | No | Source: `manual`, `threat_intel`, `community`, or `imported` |
| `expires_at` | DateTime | No | Optional expiration date |

**Response (201):**
```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "email": "spammer@example.com",
    "domain": "example.com",
    "pattern_type": "domain",
    "reason": "Known spam domain",
    "reported_by": null,
    "source": "manual",
    "is_active": true,
    "expires_at": null,
    "created_at": "2026-05-11T12:00:00Z"
  }
}
```

---

### `GET /api/v1/senders/blocked`

List blocked senders with optional filters.

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `page` | Integer | 1 | Page number |
| `page_size` | Integer | 20 | Items per page (max 100) |
| `search` | String | — | Search by email or domain |
| `is_active` | Boolean | — | Filter by active/inactive status |

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "email": "spammer@example.com",
      "domain": "example.com",
      "pattern_type": "domain",
      "reason": "Known spam domain",
      "reported_by": null,
      "source": "manual",
      "is_active": true,
      "expires_at": null,
      "created_at": "2026-05-11T12:00:00Z"
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 20,
  "total_pages": 1
}
```

---

### `DELETE /api/v1/senders/blocked/{sender_id}`

Deactivate a blocked sender (soft-delete: marks as inactive).

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `sender_id` | UUID | Path | Blocked sender ID |

**Response:**
```json
{
  "success": true,
  "data": null,
  "message": "Blocked sender deactivated"
}
```

---

### `POST /api/v1/senders/blocked/{sender_id}/deactivate`

Alternative endpoint to deactivate a blocked sender (same behavior as DELETE).

**Parameters:**

| Parameter | Type | Location | Description |
|-----------|------|----------|-------------|
| `sender_id` | UUID | Path | Blocked sender ID |

**Response:**
```json
{
  "success": true,
  "data": null,
  "message": "Blocked sender deactivated"
}
```

---

## Rate Limiting

Rate limits are applied per IP address:

| Window | Limit | Header |
|--------|:-----:|--------|
| Per minute | 60 | `X-RateLimit-PerMinute-Remaining` |
| Per hour | 1000 | `X-RateLimit-PerHour-Remaining` |

When rate limit is exceeded, the API returns:

```json
{
  "success": false,
  "error": "Rate limit exceeded. Try again in X seconds.",
  "error_code": "RATE_LIMIT_EXCEEDED"
}
```

---

## Error Codes

| Error Code | HTTP Status | Description |
|-----------|:-----------:|-------------|
| `NOT_FOUND` | 404 | Resource not found |
| `VALIDATION_ERROR` | 422 | Request validation failed |
| `RATE_LIMIT_EXCEEDED` | 429 | Too many requests |
| `FILE_TOO_LARGE` | 400 | Upload exceeds size limit |
| `INVALID_FILE_EXTENSION` | 400 | Unsupported file type |
| `INVALID_ENCODING` | 400 | Unsupported file encoding |
| `SUSPICIOUS_CONTENT` | 400 | Suspicious content detected |
| `ANALYSIS_ERROR` | 500 | Analysis processing failed |
| `INTERNAL_ERROR` | 500 | Unexpected server error |

---

## Data Types

### Analysis Status

| Status | Description |
|--------|-------------|
| `pending` | Analysis created, not yet processed |
| `processing` | Analysis in progress |
| `completed` | Analysis finished successfully |
| `failed` | Analysis encountered an error |

### Risk Level

| Level | Score Range | Description |
|-------|:-----------:|-------------|
| `safe` | 0-9 | No suspicious indicators |
| `low` | 10-24 | Minor anomalies |
| `medium` | 25-49 | Multiple suspicious signals |
| `high` | 50-79 | Strong phishing indicators |
| `critical` | 80-100 | Confirmed malicious |

### Finding Severity

| Severity | Base Score |
|----------|:----------:|
| `info` | 0 |
| `low` | 3 |
| `medium` | 10 |
| `high` | 20 |
| `critical` | 40 |

### Source Types

| Type | Description |
|------|-------------|
| `eml` | Full email file (.eml) |
| `raw_headers` | Pasted raw email headers |
| `text` | Plain text content |

### Finding Categories

| Category | Description |
|----------|-------------|
| `header` | Email header analysis findings |
| `url` | URL analysis findings |
| `dns` | DNS validation findings |
| `attachment` | Attachment analysis findings |
| `sender` | Sender analysis findings |
| `threat_intel` | Threat intelligence findings |

### Sender Pattern Types

| Pattern | Description | Example |
|---------|-------------|---------|
| `exact` | Matches exact email | `attacker@example.com` |
| `domain` | Matches entire domain | `*@example.com` |
| `wildcard` | Glob pattern match | `*@*.example.com` |

### Sender Sources

| Source | Description |
|--------|-------------|
| `manual` | Manually added by user |
| `auto_learned` | Automatically learned from safe analysis |
| `imported` | Imported from external list |
| `threat_intel` | Added by threat intelligence |
| `community` | Added from community blocklist |
