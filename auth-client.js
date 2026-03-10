/**
 * auth-client.js
 * ─────────────────────────────────────────────────────────────────────────────
 * Drop this file alongside your index.html and import it as a module.
 * It handles:
 *   • Calling /api/auth/google-login after Firebase sign-in
 *   • Storing + auto-refreshing the session JWT
 *   • Injecting the JWT into every fetch() via a thin wrapper (apiCall)
 *   • Displaying profile picture, name, and email in the header dropdown
 *
 * Usage in index.html:
 *   import { apiCall, getSessionUser } from './auth-client.js';
 *
 *   // Example: submit a review via the Express backend
 *   const res = await apiCall('/api/reviews', {
 *       method: 'POST',
 *       body: JSON.stringify({ rating: 5, reviewText: 'Great!', platform: 'Netflix' })
 *   });
 * ─────────────────────────────────────────────────────────────────────────────
 */

import { initializeApp, getApps }
    from 'https://www.gstatic.com/firebasejs/10.7.1/firebase-app.js';
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut, onAuthStateChanged }
    from 'https://www.gstatic.com/firebasejs/10.7.1/firebase-auth.js';

/* ── Config ──────────────────────────────────────────────────────────────── */
const FIREBASE_CONFIG = {
    apiKey:            "AIzaSyBcHZ8lFNCAy4xDsks5J0VYdrlsy521MxU",
    authDomain:        "loginpage-64f76.firebaseapp.com",
    projectId:         "loginpage-64f76",
    storageBucket:     "loginpage-64f76.firebasestorage.app",
    messagingSenderId: "59125480363",
    appId:             "1:59125480363:web:8f8947a5f022868b2730ee",
};

const API_BASE = 'https://your-api-domain.com';  // ← change to your Express server URL

/* ── Firebase init ───────────────────────────────────────────────────────── */
const fbApp    = getApps().length ? getApps()[0] : initializeApp(FIREBASE_CONFIG);
const auth     = getAuth(fbApp);
const provider = new GoogleAuthProvider();
provider.addScope('profile');
provider.addScope('email');

/* ── Session token storage (in-memory + sessionStorage, never localStorage) ─
   We use sessionStorage so the JWT is cleared when the browser tab closes.
   For persistent login, switch to localStorage but rotate the token on use. */
let _sessionToken = sessionStorage.getItem('lumin_session') || null;
let _sessionUser  = null;

try {
    const raw = sessionStorage.getItem('lumin_user');
    if (raw) _sessionUser = JSON.parse(raw);
} catch(_) {}

/* ── Public: get the current session user object ─────────────────────────── */
export function getSessionUser() { return _sessionUser; }

/* ── Thin fetch wrapper that automatically injects the Bearer token ──────── */
export async function apiCall(path, options = {}) {
    const token = _sessionToken;
    if (!token) throw new Error('Not authenticated. Please sign in.');

    const res = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${token}`,
            ...(options.headers || {}),
        },
    });

    /* If server returns 401 the session has expired — force a fresh login */
    if (res.status === 401) {
        _sessionToken = null;
        sessionStorage.removeItem('lumin_session');
        sessionStorage.removeItem('lumin_user');
        window.dispatchEvent(new CustomEvent('lumin:session-expired'));
        throw new Error('Session expired. Please sign in again.');
    }

    return res;
}

/* ── Step 4-5: Exchange Firebase ID token → our backend session JWT ──────── */
async function loginWithBackend(firebaseUser) {
    /* Get a fresh Firebase ID token (valid 1 hour, auto-refreshed) */
    const idToken = await firebaseUser.getIdToken(/* forceRefresh= */ false);

    const res = await fetch(`${API_BASE}/api/auth/google-login`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${idToken}`,
        },
    });

    if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || 'Backend login failed.');
    }

    const { sessionToken, user } = await res.json();

    /* Store JWT and user profile */
    _sessionToken = sessionToken;
    _sessionUser  = user;
    sessionStorage.setItem('lumin_session', sessionToken);
    sessionStorage.setItem('lumin_user', JSON.stringify(user));

    return user;
}

/* ── Update the header UI with profile data ──────────────────────────────── */
function renderProfile(user) {
    if (!user) return;

    const { displayName = 'User', email = '', photoURL = '' } = user;
    const firstName = displayName.split(' ')[0];
    const initials  = displayName.split(' ').map(w => w[0]).join('').substring(0,2).toUpperCase();

    /* Helper: set avatar img or fallback initials */
    function setAvatar(imgId, fallbackId) {
        const img      = document.getElementById(imgId);
        const fallback = document.getElementById(fallbackId);
        if (!img || !fallback) return;
        fallback.textContent = initials;
        if (photoURL) {
            img.src              = photoURL;
            img.style.display    = 'block';
            fallback.style.display = 'none';
            img.onerror          = () => {
                img.style.display      = 'none';
                fallback.style.display = 'flex';
            };
        } else {
            img.style.display      = 'none';
            fallback.style.display = 'flex';
        }
    }

    setAvatar('profileAvatarImg',    'profileAvatarFallback');
    setAvatar('pdAvatarLg',          'pdAvatarLgFallback');

    const nameLabel = document.getElementById('profileNameLabel');
    const pdName    = document.getElementById('pdName');
    const pdEmail   = document.getElementById('pdEmail');
    if (nameLabel) nameLabel.textContent = firstName;
    if (pdName)    pdName.textContent    = displayName;
    if (pdEmail)   pdEmail.textContent   = email;

    const loginBtn  = document.getElementById('loginButtonContainer');
    const welcomeEl = document.getElementById('welcomeContainer');
    if (loginBtn)  loginBtn.style.display  = 'none';
    if (welcomeEl) welcomeEl.style.display = 'flex';
}

function renderLoggedOut() {
    const loginBtn  = document.getElementById('loginButtonContainer');
    const welcomeEl = document.getElementById('welcomeContainer');
    if (loginBtn)  loginBtn.style.display  = 'flex';
    if (welcomeEl) welcomeEl.style.display = 'none';
}

/* ── Firebase auth state listener ───────────────────────────────────────── */
onAuthStateChanged(auth, async (firebaseUser) => {
    if (firebaseUser) {
        try {
            /* If we already have a cached session from this tab, just paint the UI */
            if (_sessionUser) {
                renderProfile(_sessionUser);
            } else {
                /* First load — exchange Firebase token with backend */
                const user = await loginWithBackend(firebaseUser);
                renderProfile(user);
            }
        } catch (err) {
            console.error('Auth sync error:', err);
            renderLoggedOut();
        }
    } else {
        _sessionToken = null;
        _sessionUser  = null;
        sessionStorage.removeItem('lumin_session');
        sessionStorage.removeItem('lumin_user');
        renderLoggedOut();
    }

    /* Notify other modules (e.g. reviews) */
    if (typeof window.__onAuthUser === 'function') {
        window.__onAuthUser(firebaseUser);
    }
});

/* ── Expose globals for onclick handlers in HTML ─────────────────────────── */
window.openLoginModal = () => {
    document.getElementById('loginModal')?.classList.add('active');
};
window.closeLoginModal = () => {
    document.getElementById('loginModal')?.classList.remove('active');
};
window.googleLogin = () =>
    signInWithPopup(auth, provider)
        .then(() => window.closeLoginModal())
        .catch(e => alert(e.message));

window.logout = async () => {
    await signOut(auth);
    closeProfileDropdown();
};

window.toggleProfileDropdown = () => {
    const dd  = document.getElementById('profileDropdown');
    const btn = document.getElementById('profileTrigger');
    if (!dd || !btn) return;
    const open = !dd.classList.contains('open');
    dd.classList.toggle('open', open);
    btn.setAttribute('aria-expanded', String(open));
};
window.closeProfileDropdown = () => {
    const dd  = document.getElementById('profileDropdown');
    const btn = document.getElementById('profileTrigger');
    dd?.classList.remove('open');
    btn?.setAttribute('aria-expanded', 'false');
};

document.addEventListener('click', (e) => {
    const trigger  = document.getElementById('profileTrigger');
    const dropdown = document.getElementById('profileDropdown');
    if (!trigger || !dropdown) return;
    if (!trigger.contains(e.target) && !dropdown.contains(e.target)) {
        window.closeProfileDropdown?.();
    }
});
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') window.closeProfileDropdown?.();
});
