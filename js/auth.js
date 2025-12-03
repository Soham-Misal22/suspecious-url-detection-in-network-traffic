// FlowGuard AI - Authentication Utilities

// Check if user is authenticated
function isAuthenticated() {
  const user = localStorage.getItem('flowguard_user');
  return user !== null;
}

// Get current user
function getUser() {
  const userStr = localStorage.getItem('flowguard_user');
  return userStr ? JSON.parse(userStr) : null;
}

// Check if user has specific role
function hasRole(role) {
  const user = getUser();
  return user && user.role === role;
}

// Logout function
function logout() {
  localStorage.removeItem('flowguard_user');
  window.location.href = 'index.html';
}

// Require authentication (redirect if not logged in)
function requireAuth(requiredRole = null) {
  if (!isAuthenticated()) {
    window.location.href = 'login.html';
    return false;
  }
  
  if (requiredRole && !hasRole(requiredRole)) {
    alert('Access denied. Insufficient permissions.');
    window.location.href = 'login.html';
    return false;
  }
  
  return true;
}

// Show toast notification
function showToast(message, type = 'info') {
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
      ${type === 'success' ? '<polyline points="20 6 9 17 4 12"/>' : 
        type === 'error' ? '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>' :
        '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>'}
    </svg>
    <span>${message}</span>
  `;
  
  document.body.appendChild(toast);
  
  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

// Show loading overlay
function showLoading() {
  const overlay = document.createElement('div');
  overlay.className = 'loading-overlay';
  overlay.id = 'loading-overlay';
  overlay.innerHTML = '<div class="spinner"></div>';
  document.body.appendChild(overlay);
}

// Hide loading overlay
function hideLoading() {
  const overlay = document.getElementById('loading-overlay');
  if (overlay) {
    overlay.remove();
  }
}
