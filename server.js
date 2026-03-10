/**
 * ─────────────────────────────────────────────────────────────────────────────
 *  LUMIN — Express + MongoDB + Firebase Admin Backend
 *
 *  Auth flow:
 *    1.  User clicks "Sign in with Google" on the frontend (Firebase client SDK)
 *    2.  Firebase returns an ID token (JWT) to the frontend
 *    3.  Frontend sends the token in the Authorization header on every request
 *    4.  This server verifies the token with Firebase Admin SDK
 *    5.  On first login the user profile is upserted into MongoDB
 *    6.  A signed JWT session token is returned so the frontend can call
 *        protected endpoints without re-sending the Firebase token every time
 *
 *  Install:
 *    npm install express mongoose firebase-admin jsonwebtoken
 *                cors helmet express-rate-limit dotenv morgan
 * ─────────────────────────────────────────────────────────────────────────────
 */

'use strict';
require('dotenv').config();

const express       = require('express');
const mongoose      = require('mongoose');
const admin         = require('firebase-admin');
const jwt           = require('jsonwebtoken');
const cors          = require('cors');
const helmet        = require('helmet');
const rateLimit     = require('express-rate-limit');
const morgan        = require('morgan');

/* ══════════════════════════════════════════════════════════════════════════
   ENVIRONMENT VARIABLES  (.env)
   ══════════════════════════════════════════════════════════════════════════
   PORT                = 4000
   MONGO_URI           = mongodb+srv://<user>:<pass>@cluster0.xxxx.mongodb.net/lumin
   JWT_SECRET          = a_long_random_secret_string_at_least_32_chars
   FIREBASE_PROJECT_ID = loginpage-64f76
   FIREBASE_CLIENT_EMAIL = firebase-adminsdk-xxx@loginpage-64f76.iam.gserviceaccount.com
   FIREBASE_PRIVATE_KEY  = "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
   CLIENT_ORIGIN       = https://your-frontend-domain.com
   ══════════════════════════════════════════════════════════════════════════ */

const {
    PORT           = 4000,
    MONGO_URI,
    JWT_SECRET,
    FIREBASE_PROJECT_ID,
    FIREBASE_CLIENT_EMAIL,
    FIREBASE_PRIVATE_KEY,
    CLIENT_ORIGIN  = '*',
} = process.env;

if (!MONGO_URI || !JWT_SECRET || !FIREBASE_PROJECT_ID || !FIREBASE_CLIENT_EMAIL || !FIREBASE_PRIVATE_KEY) {
    console.error('❌  Missing required environment variables. Check your .env file.');
    process.exit(1);
}

/* ══════════════════════════════════════════════════════════════════════════
   FIREBASE ADMIN INIT
   ══════════════════════════════════════════════════════════════════════════ */
admin.initializeApp({
    credential: admin.credential.cert({
        projectId:   FIREBASE_PROJECT_ID,
        clientEmail: FIREBASE_CLIENT_EMAIL,
        // Newline escape is needed when key is stored as a single-line env var
        privateKey:  FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
    }),
});

/* ══════════════════════════════════════════════════════════════════════════
   MONGODB SCHEMAS
   ══════════════════════════════════════════════════════════════════════════ */

/* User — upserted on every login so profile stays fresh */
const userSchema = new mongoose.Schema({
    uid:         { type: String, required: true, unique: true, index: true },
    email:       { type: String, required: true, lowercase: true, trim: true },
    displayName: { type: String, default: '' },
    photoURL:    { type: String, default: '' },
    provider:    { type: String, default: 'google' },
    role:        { type: String, enum: ['user', 'admin'], default: 'user' },
    createdAt:   { type: Date, default: Date.now },
    lastLoginAt: { type: Date, default: Date.now },
}, { versionKey: false });

/* Review */
const reviewSchema = new mongoose.Schema({
    userId:     { type: String, required: true, index: true },   // Firebase UID
    userName:   { type: String, required: true },
    userEmail:  { type: String, required: true },
    photoURL:   { type: String, default: '' },
    rating:     { type: Number, required: true, min: 1, max: 5 },
    reviewText: { type: String, required: true, trim: true, maxlength: 400 },
    platform:   { type: String, default: null },
    createdAt:  { type: Date, default: Date.now, index: -1 },    // descending index for sort
}, { versionKey: false });

const User   = mongoose.model('User',   userSchema);
const Review = mongoose.model('Review', reviewSchema);

/* ══════════════════════════════════════════════════════════════════════════
   APP SETUP
   ══════════════════════════════════════════════════════════════════════════ */
const app = express();

app.use(helmet());                          // Sets secure HTTP headers
app.use(cors({ origin: CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: '32kb' }));   // Cap payload size
app.use(morgan('dev'));                      // Request logging

/* ── Global rate limiter: 120 req / 15 min per IP ── */
app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders:   false,
    message: { error: 'Too many requests — please slow down.' },
}));

/* ══════════════════════════════════════════════════════════════════════════
   MIDDLEWARE — VERIFY FIREBASE ID TOKEN
   ══════════════════════════════════════════════════════════════════════════
   Frontend usage:
     const idToken = await firebase.auth().currentUser.getIdToken(true);
     fetch('/api/protected', {
         headers: { 'Authorization': `Bearer ${idToken}` }
     });
   ══════════════════════════════════════════════════════════════════════════ */
async function requireFirebaseToken(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const idToken    = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

    if (!idToken) {
        return res.status(401).json({ error: 'No token provided.' });
    }

    try {
        // verifyIdToken also checks expiry and token revocation
        const decoded = await admin.auth().verifyIdToken(idToken, /* checkRevoked= */ true);
        req.firebaseUser = decoded;   // { uid, email, name, picture, ... }
        next();
    } catch (err) {
        const msg = err.code === 'auth/id-token-revoked'
            ? 'Session revoked — please sign in again.'
            : 'Invalid or expired token.';
        return res.status(401).json({ error: msg });
    }
}

/* ── Verify our own JWT (issued after first login) ── */
function requireJWT(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const token      = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

    if (!token) return res.status(401).json({ error: 'No token provided.' });

    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Invalid or expired session. Please sign in again.' });
    }
}

/* ══════════════════════════════════════════════════════════════════════════
   ROUTES
   ══════════════════════════════════════════════════════════════════════════ */

/* ── Health check ── */
app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

/* ─────────────────────────────────────────────────────────────────────────
   POST /api/auth/google-login
   ─────────────────────────────────────────────────────────────────────────
   Step 4 & 5 of the auth flow.

   Frontend calls this once after signInWithPopup succeeds:

     const idToken = await firebase.auth().currentUser.getIdToken();
     const res = await fetch('/api/auth/google-login', {
         method: 'POST',
         headers: {
             'Content-Type': 'application/json',
             'Authorization': `Bearer ${idToken}`
         }
     });
     const { sessionToken, user } = await res.json();
     // Store sessionToken in memory / sessionStorage for future requests

   Returns:
     {
       sessionToken: "<signed JWT valid 7 days>",
       user: { uid, email, displayName, photoURL, role, createdAt }
     }
   ───────────────────────────────────────────────────────────────────────── */
app.post('/api/auth/google-login', requireFirebaseToken, async (req, res) => {
    const { uid, email, name, picture } = req.firebaseUser;

    try {
        /* Upsert user — creates on first login, updates profile on subsequent logins */
        const user = await User.findOneAndUpdate(
            { uid },
            {
                $set: {
                    email:       email?.toLowerCase() || '',
                    displayName: name    || '',
                    photoURL:    picture || '',
                    lastLoginAt: new Date(),
                },
                $setOnInsert: {
                    uid,
                    provider:  'google',
                    role:      'user',
                    createdAt: new Date(),
                },
            },
            { upsert: true, new: true, runValidators: true }
        );

        /* Issue our own short-lived JWT so subsequent API calls don't need
           a Firebase token (Firebase verification adds ~50ms per request). */
        const sessionToken = jwt.sign(
            { uid: user.uid, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: '7d', issuer: 'lumin-api' }
        );

        return res.status(200).json({
            sessionToken,
            user: {
                uid:         user.uid,
                email:       user.email,
                displayName: user.displayName,
                photoURL:    user.photoURL,
                role:        user.role,
                createdAt:   user.createdAt,
            },
        });
    } catch (err) {
        console.error('Login error:', err);
        return res.status(500).json({ error: 'Login failed. Please try again.' });
    }
});

/* ─────────────────────────────────────────────────────────────────────────
   GET /api/auth/me  — return current user profile (JWT protected)
   ───────────────────────────────────────────────────────────────────────── */
app.get('/api/auth/me', requireJWT, async (req, res) => {
    try {
        const user = await User.findOne({ uid: req.user.uid }).select('-__v').lean();
        if (!user) return res.status(404).json({ error: 'User not found.' });
        return res.json({ user });
    } catch (err) {
        return res.status(500).json({ error: 'Server error.' });
    }
});

/* ─────────────────────────────────────────────────────────────────────────
   GET /api/reviews  — public, paginated, newest first
   ───────────────────────────────────────────────────────────────────────── */
app.get('/api/reviews', async (req, res) => {
    const page  = Math.max(1, parseInt(req.query.page)  || 1);
    const limit = Math.min(50, parseInt(req.query.limit) || 20);
    const skip  = (page - 1) * limit;

    try {
        const [reviews, total] = await Promise.all([
            Review.find()
                .sort({ createdAt: -1 })
                .skip(skip)
                .limit(limit)
                .lean(),
            Review.countDocuments(),
        ]);

        return res.json({
            reviews,
            pagination: { page, limit, total, pages: Math.ceil(total / limit) },
        });
    } catch (err) {
        return res.status(500).json({ error: 'Could not fetch reviews.' });
    }
});

/* ─────────────────────────────────────────────────────────────────────────
   POST /api/reviews  — JWT protected
   ───────────────────────────────────────────────────────────────────────── */

/* Stricter rate limit for writes: 10 reviews per hour per IP */
const reviewWriteLimit = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 10,
    message: { error: 'You\'ve posted too many reviews. Please wait a while.' },
});

app.post('/api/reviews', requireJWT, reviewWriteLimit, async (req, res) => {
    const { rating, reviewText, platform } = req.body;

    /* ── Validation ── */
    const errors = [];
    if (!rating || !Number.isInteger(+rating) || +rating < 1 || +rating > 5)
        errors.push('Rating must be an integer between 1 and 5.');
    if (!reviewText || typeof reviewText !== 'string' || reviewText.trim().length < 5)
        errors.push('Review text must be at least 5 characters.');
    if (reviewText?.trim().length > 400)
        errors.push('Review text must not exceed 400 characters.');
    if (errors.length) return res.status(400).json({ errors });

    try {
        /* Fetch up-to-date profile from DB (not just JWT payload) */
        const user = await User.findOne({ uid: req.user.uid }).lean();
        if (!user) return res.status(404).json({ error: 'User account not found.' });

        /* ── One review per user per platform per day (spam prevention) ── */
        const since     = new Date(Date.now() - 24 * 60 * 60 * 1000);
        const duplicate = await Review.findOne({
            userId:   req.user.uid,
            platform: platform || null,
            createdAt: { $gte: since },
        }).lean();
        if (duplicate) {
            return res.status(429).json({
                error: 'You have already submitted a review for this platform today.',
            });
        }

        const review = await Review.create({
            userId:     user.uid,
            userName:   user.displayName || user.email.split('@')[0],
            userEmail:  user.email,
            photoURL:   user.photoURL,
            rating:     +rating,
            reviewText: reviewText.trim(),
            platform:   platform || null,
        });

        return res.status(201).json({ review });
    } catch (err) {
        console.error('Review create error:', err);
        return res.status(500).json({ error: 'Could not save review. Please try again.' });
    }
});

/* ─────────────────────────────────────────────────────────────────────────
   DELETE /api/reviews/:id  — owner or admin only
   ───────────────────────────────────────────────────────────────────────── */
app.delete('/api/reviews/:id', requireJWT, async (req, res) => {
    try {
        const review = await Review.findById(req.params.id).lean();
        if (!review) return res.status(404).json({ error: 'Review not found.' });

        const isOwner = review.userId === req.user.uid;
        const isAdmin = req.user.role  === 'admin';
        if (!isOwner && !isAdmin) {
            return res.status(403).json({ error: 'Not authorised to delete this review.' });
        }

        await Review.deleteOne({ _id: req.params.id });
        return res.json({ message: 'Review deleted.' });
    } catch (err) {
        return res.status(500).json({ error: 'Could not delete review.' });
    }
});

/* ── 404 fallback ── */
app.use((_req, res) => res.status(404).json({ error: 'Route not found.' }));

/* ── Global error handler ── */
app.use((err, _req, res, _next) => {
    console.error('Unhandled error:', err);
    res.status(500).json({ error: 'Internal server error.' });
});

/* ══════════════════════════════════════════════════════════════════════════
   START
   ══════════════════════════════════════════════════════════════════════════ */
async function start() {
    try {
        await mongoose.connect(MONGO_URI, {
            serverSelectionTimeoutMS: 5000,
        });
        console.log('✅  MongoDB connected');

        app.listen(PORT, () =>
            console.log(`🚀  Lumin API running on http://localhost:${PORT}`)
        );
    } catch (err) {
        console.error('❌  Startup failed:', err.message);
        process.exit(1);
    }
}
start();
