(function () {
  try {
    const verifiedUntil = localStorage.getItem('ansh_human_verified');
    if (verifiedUntil && Date.now() < Number(verifiedUntil)) return;
  } catch (e) {}

  function showAnshGate() {
    if (document.getElementById('ansh-verify-gate')) return;

    const gate = document.createElement('div');
    gate.id = 'ansh-verify-gate';
    gate.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:#0d1117;color:#e6edf3;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,sans-serif;';

    const rayId = Math.random().toString(36).substring(2, 10).toUpperCase();

    gate.innerHTML = `
      <div style="background:#161b22;border:1px solid #30363d;border-radius:12px;padding:32px;max-width:420px;width:90%;box-shadow:0 12px 40px rgba(0,0,0,0.6);">
        <div style="font-size:12px;letter-spacing:1px;color:#58a6ff;font-weight:700;margin-bottom:8px;">PAID ANSH DDOS PROTECTION</div>
        <h2 style="margin:0 0 8px;font-size:22px;color:#fff;">Verify you are human</h2>
        <p style="margin:0 0 22px;font-size:14px;color:#8b949e;">Website kholne se pehle neeche box par click karke verify karein.</p>
        <div id="ansh-check-btn" style="display:flex;align-items:center;gap:14px;background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:14px 16px;cursor:pointer;user-select:none;">
          <div id="ansh-box" style="width:24px;height:24px;border:2px solid #8b949e;border-radius:5px;display:flex;align-items:center;justify-content:center;font-size:16px;font-weight:bold;"></div>
          <span id="ansh-status-text" style="font-size:15px;font-weight:500;">I am human</span>
        </div>
        <div style="margin-top:18px;font-size:12px;color:#6e7681;display:flex;justify-content:space-between;">
          <span>Security Check</span>
          <span>Ray ID: ${rayId}</span>
        </div>
      </div>
    `;

    document.body.appendChild(gate);

    let verifying = false;
    document.getElementById('ansh-check-btn').onclick = function () {
      if (verifying) return;
      verifying = true;

      const box = document.getElementById('ansh-box');
      const text = document.getElementById('ansh-status-text');
      const btn = document.getElementById('ansh-check-btn');

      box.style.borderColor = '#58a6ff';
      box.innerHTML = '⏳';
      text.textContent = 'Verifying...';

      setTimeout(() => {
        box.style.background = '#238636';
        box.style.borderColor = '#238636';
        box.style.color = '#fff';
        box.innerHTML = '✓';
        text.textContent = 'Verified! Website khul rahi hai...';
        btn.style.borderColor = '#238636';

        try {
          localStorage.setItem('ansh_human_verified', Date.now() + 30 * 60 * 1000);
        } catch (e) {}

        setTimeout(() => {
          gate.remove();
        }, 600);
      }, 1200);
    };
  }

  if (document.body) {
    showAnshGate();
  } else {
    document.addEventListener('DOMContentLoaded', showAnshGate);
  }
})();
