# FlowGuard AI

A full-stack network security web application for storing and managing unsafe URLs detected by ML-powered analysis pipelines.

## 🛡️ Features

- **Centralized URL Database**: Store and manage unsafe URLs in one secure location
- **Role-Based Access**: Separate User (read-only) and Admin (full CRUD) roles
- **Modern UI**: Dark-themed glassmorphism design with smooth animations
- **RESTful API**: Complete API for integration with browser extensions and ML pipelines
- **Real-time Statistics**: Dashboard with charts and analytics
- **Search & Filter**: Powerful filtering by risk level, source, and category
- **Responsive Design**: Works perfectly on desktop, tablet, and mobile

## 🚀 Quick Start

### Prerequisites

- Node.js (v14 or higher)
- npm or yarn

### Installation

1. Clone or navigate to the project directory:
```bash
cd "c:\Users\misal\OneDrive\Desktop\CS project\website"
```

2. Install dependencies:
```bash
npm install
```

3. Start the server:
```bash
npm start
```

4. Open your browser and navigate to:
```
http://localhost:3000
```

## 📱 Demo Credentials

### User Account
- Email: `user@demo.com`
- Password: `user123`
- Access: Read-only dashboard

### Admin Account
- Email: `admin@demo.com`
- Password: `admin123`
- Access: Full URL management

## 📁 Project Structure

```
website/
├── index.html              # Landing page
├── login.html              # Role selection
├── user-login.html         # User authentication
├── admin-login.html        # Admin authentication
├── user-dashboard.html     # User dashboard
├── admin-dashboard.html    # Admin overview
├── admin-urls.html         # URL management (CRUD)
├── docs.html               # Documentation
├── css/
│   └── styles.css          # Global styles & design system
├── js/
│   └── auth.js             # Authentication utilities
├── assets/
│   └── logo.svg            # FlowGuard AI logo
├── server/
│   ├── server.js           # Express server
│   ├── models/
│   │   └── UnsafeUrl.js    # Database model
│   ├── routes/
│   │   ├── auth.js         # Auth endpoints
│   │   └── urls.js         # URL CRUD endpoints
│   └── middleware/
│       └── auth.js         # JWT verification
└── package.json
```

## 🔌 API Endpoints

### Authentication
- `POST /api/auth/login` - Login and get JWT token

### URL Management
- `GET /api/unsafe-urls` - Get all unsafe URLs (with filters)
- `GET /api/unsafe-urls/:id` - Get single URL
- `POST /api/unsafe-urls` - Create new URL (Admin only)
- `PUT /api/unsafe-urls/:id` - Update URL (Admin only)
- `DELETE /api/unsafe-urls/:id` - Delete URL (Admin only)
- `POST /api/ingest/unsafe-url` - External system ingestion (upsert)
- `GET /api/stats` - Get statistics

### Query Parameters for GET /api/unsafe-urls
- `search` - Search by URL or domain
- `risk` - Filter by risk level (Low, Medium, High)
- `source` - Filter by source (model, manual)
- `category` - Filter by category (Phishing, Malware, Ads, Unknown)
- `page` - Page number
- `limit` - Items per page

## 🎨 Design System

### Colors
- Background: `#050816` (dark navy)
- Accent Cyan: `#00F5FF`
- Accent Purple: `#7C3AED`
- Success: `#22c55e`
- Danger: `#ef4444`

### Typography
- Headings: Poppins / Montserrat
- Body: Inter

### Components
- Glassmorphism cards with backdrop blur
- Smooth animations (fade-up, slide-in)
- Hover effects with glow
- Toast notifications
- Modal dialogs

## 🔒 Security

- JWT-based authentication
- Password hashing with bcrypt
- Role-based access control (RBAC)
- Protected API endpoints
- CORS configuration

## 📖 Documentation

Visit `/docs.html` for comprehensive documentation including:
- Architecture overview
- API endpoint details
- Integration guide
- Security & roles

## 🛠️ Development

### Run in development mode with auto-reload:
```bash
npm run dev
```

### Environment Variables
Create a `.env` file in the root directory:
```
PORT=3000
JWT_SECRET=your-secret-key-here
```

## 📊 Database

The application uses SQLite for simplicity and portability. The database file (`database.db`) is created automatically in the `server/` directory on first run.

### Schema
```sql
CREATE TABLE unsafe_urls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url TEXT NOT NULL UNIQUE,
  domain TEXT,
  riskScore REAL,
  riskLevel TEXT CHECK(riskLevel IN ('Low', 'Medium', 'High')),
  category TEXT CHECK(category IN ('Phishing', 'Malware', 'Ads', 'Unknown', 'Other')),
  source TEXT CHECK(source IN ('model', 'manual')),
  firstDetected DATETIME DEFAULT CURRENT_TIMESTAMP,
  lastSeen DATETIME DEFAULT CURRENT_TIMESTAMP,
  notes TEXT,
  blockedCount INTEGER DEFAULT 0
);
```

## 🤝 Integration

To integrate with FlowGuard AI:

1. Authenticate via `/api/auth/login`
2. Store the JWT token
3. Send unsafe URLs to `/api/ingest/unsafe-url`
4. Fetch URL list via `/api/unsafe-urls` for blocking

Example:
```javascript
// Submit unsafe URL
fetch('http://localhost:3000/api/ingest/unsafe-url', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    url: 'http://malicious-site.com',
    domain: 'malicious-site.com',
    riskLevel: 'High',
    riskScore: 0.95,
    category: 'Phishing',
    source: 'model'
  })
});
```

## 📝 License

MIT License - Feel free to use this project for educational purposes.

## 👨‍💻 Author

FlowGuard AI Team - CS Project 2025

---

**Note**: This is a demonstration project with hardcoded demo credentials. For production use, implement proper user management, database security, and environment-based configuration.
