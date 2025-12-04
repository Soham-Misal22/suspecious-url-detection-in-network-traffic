const express = require('express');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const authRoutes = require('./routes/auth');
const urlRoutes = require('./routes/urls');
const safeUrlRoutes = require('./routes/safeUrls');
const { UnsafeUrl } = require('./models/UnsafeUrl');
const { SafeUrl } = require('./models/SafeUrl');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve static files
app.use(express.static(path.join(__dirname, '..')));

// API Routes
app.use('/api/auth', authRoutes);
app.use('/api', urlRoutes);
app.use('/api', safeUrlRoutes);

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'FlowGuard AI API is running' });
});

// Serve index.html for root
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'index.html'));
});

// Error handling middleware
app.use((err, req, res, next) => {
    console.error('Error:', err);
    res.status(500).json({ error: 'Internal server error' });
});

// Start server
app.listen(PORT, () => {
    // Initialize demo data
    UnsafeUrl.initializeDemoData();
    SafeUrl.initializeDemoData();

    console.log(`
╔═══════════════════════════════════════════════════════╗
║                                                       ║
║           🛡️  FlowGuard AI Server Running 🛡️          ║
║                                                       ║
║   Server:  http://localhost:${PORT}                     ║
║   API:     http://localhost:${PORT}/api                 ║
║   Health:  http://localhost:${PORT}/api/health          ║
║                                                       ║
║   Frontend pages:                                     ║
║   - Landing:        http://localhost:${PORT}/            ║
║   - Login:          http://localhost:${PORT}/login.html  ║
║   - User Dashboard: http://localhost:${PORT}/user-dashboard.html  ║
║   - Admin Dashboard: http://localhost:${PORT}/admin-dashboard.html  ║
║   - URL Management: http://localhost:${PORT}/admin-urls.html  ║
║   - About Us:       http://localhost:${PORT}/about.html  ║
║                                                       ║
║   🔥 Note: Using Firebase Firestore (Data is persistent)  ║
║                                                       ║
╚═══════════════════════════════════════════════════════╝
  `);
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\nShutting down gracefully...');
    process.exit(0);
});

module.exports = app;
