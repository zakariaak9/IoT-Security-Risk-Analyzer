document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    
    const un = document.getElementById('username').value;
    const pw = document.getElementById('password').value;
    const errDiv = document.getElementById('loginError');
    const btn = document.getElementById('loginBtn');
    
    const originalText = btn.innerHTML;
    btn.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Authenticating...';
    btn.disabled = true;
    errDiv.innerText = '';

    try {
        const response = await fetch('/api/v1/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: un, password: pw })
        });

        if (!response.ok) {
            throw new Error('Invalid username or password');
        }

        const data = await response.json();
        
        // Save the secure token
        localStorage.setItem('iot_admin_token', data.access_token);
        
        // Redirect to dashboard
        window.location.href = '/dashboard';
    } catch (e) {
        errDiv.innerText = e.message;
        btn.innerHTML = originalText;
        btn.disabled = false;
    }
});
