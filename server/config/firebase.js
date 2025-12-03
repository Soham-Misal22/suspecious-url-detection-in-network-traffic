const admin = require('firebase-admin');
require('dotenv').config();

// Initialize Firebase Admin SDK
if (!admin.apps.length) {
    let serviceAccount;

    try {
        if (process.env.FIREBASE_SERVICE_ACCOUNT) {
            // If running in cloud (Render/Heroku) with env var
            serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
        } else {
            // If running locally with file
            serviceAccount = require('./serviceAccountKey.json');
        }

        admin.initializeApp({
            credential: admin.credential.cert(serviceAccount)
        });

        console.log('🔥 Firebase Firestore Connected');
    } catch (error) {
        console.error('❌ Failed to initialize Firebase:', error.message);
        console.error('Ensure FIREBASE_SERVICE_ACCOUNT env var is set or serviceAccountKey.json exists.');
    }
}

const db = admin.firestore();

module.exports = db;
