// Particles: light drifting lines
(function particles(){
  const canvas = document.getElementById('particles');
  const ctx = canvas.getContext('2d');
  let W, H, lines = [];

  function resize(){
    W = canvas.width = window.innerWidth;
    H = canvas.height = window.innerHeight;
    lines = new Array(80).fill(0).map(() => ({
      x: Math.random()*W,
      y: Math.random()*H,
      vx: (Math.random()*0.6-0.3),
      vy: (Math.random()*0.6-0.3),
      l: Math.random()*40+20,
      a: Math.random()*0.5+0.2
    }));
  }
  window.addEventListener('resize', resize); resize();

  function step(){
    ctx.clearRect(0,0,W,H);
    ctx.globalAlpha = 0.7;
    lines.forEach(p => {
      p.x += p.vx; p.y += p.vy;
      if(p.x<0||p.x>W) p.vx*=-1;
      if(p.y<0||p.y>H) p.vy*=-1;
      ctx.beginPath();
      ctx.moveTo(p.x, p.y);
      ctx.lineTo(p.x + p.l*p.vx*3, p.y + p.l*p.vy*3);
      ctx.strokeStyle = 'rgba(140,200,255,'+p.a+')';
      ctx.lineWidth = 1;
      ctx.stroke();
    });
    requestAnimationFrame(step);
  }
  step();
})();

// UI elements
const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const loadingWrapper = document.getElementById('loadingWrapper');
const blockBar = document.getElementById('blockBar');
const resultBox = document.getElementById('result');
const scoreBadge = document.getElementById('scoreBadge');
const verdictText = document.getElementById('verdictText');
const reasonsList = document.getElementById('reasons');
const openOriginalBtn = document.getElementById('openOriginalBtn');
const speakBtn = document.getElementById('speakBtn');
const jsonOutputWrapper = document.getElementById('jsonOutputWrapper');
const jsonOutput = document.getElementById('jsonOutput');
const toggleJsonBtn = document.getElementById('toggleJsonBtn');

// Build 30 block cells
const BLOCKS = 30;
function makeBlocks(){
  blockBar.innerHTML = '';
  for(let i=0; i<BLOCKS; i++){
    const d = document.createElement('div');
    blockBar.appendChild(d);
  }
}
makeBlocks();

function animateBlocks(){
  const cells = Array.from(blockBar.children);
  cells.forEach(c => c.classList.remove('filled'));
  let i = 0;
  blockBar.setAttribute('aria-valuenow','0');
  return new Promise(resolve => {
    const timer = setInterval(() => {
      if(i < cells.length){
        cells[i].classList.add('filled');
        const pct = Math.round(((i + 1) / BLOCKS) * 100);
        blockBar.setAttribute('aria-valuenow', String(pct));
        i++;
      } else {
        clearInterval(timer);
        resolve();
      }
    }, 60); // ~1.8s total
  });
}

function setVerdictClasses(score){
  resultBox.classList.remove('good', 'warn', 'bad');
  if(score >= 75) resultBox.classList.add('good');
  else if(score >= 45) resultBox.classList.add('warn');
  else resultBox.classList.add('bad');
}

function speak(text){
  try {
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate = 1.0;
    utter.pitch = 1.0;
    speechSynthesis.cancel();
    speechSynthesis.speak(utter);
  } catch (e) { /* ignore */ }
}

async function analyze(){
  const url = urlInput.value.trim();
  if(!url){
    alert('Please enter a URL.');
    return;
  }

  // Reset UI
  resultBox.classList.add('hidden');
  openOriginalBtn.disabled = true;
  openOriginalBtn.onclick = null;
  jsonOutputWrapper.classList.add('hidden'); // hide JSON panel initially

  loadingWrapper.classList.remove('hidden');
  loadingWrapper.setAttribute('aria-hidden', 'false');
  makeBlocks();  // reset blocks

  // Start the retro progress animation
  const progressPromise = animateBlocks();

  // Send to backend
  let analysis = null;
  try {
    const res = await fetch('/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    analysis = await res.json();
    console.log("Backend response:", analysis);
  } catch (e) {
    analysis = { verdict: 'unknown', score: 50, reasons: ['Network error'] };
  }

  // Ensure block animation has run at least once
  await progressPromise;

  loadingWrapper.classList.add('hidden');
  loadingWrapper.setAttribute('aria-hidden', 'true');

  // Show results
  const verdict = (analysis.verdict || 'unknown').toLowerCase();
  const score = Math.max(0, Math.min(100, analysis.score || 0));
  const reasons = Array.isArray(analysis.reasons) ? analysis.reasons : [];

  setVerdictClasses(score);
  scoreBadge.textContent = score + '%';
  verdictText.textContent = verdict.charAt(0).toUpperCase() + verdict.slice(1);
  reasonsList.innerHTML = '';

  // Normal reasons
  reasons.forEach(r => {
    const li = document.createElement('li');
    li.textContent = r;
    reasonsList.appendChild(li);
  });

  // ===== VIRUSTOTAL RESULTS =====
  const virustotalResults = analysis.virustotal_results || {};
  const flaggedEngines = virustotalResults.flagged_by || [];
  if (flaggedEngines.length > 0) {
    const header = document.createElement('li');
    header.textContent = '— VirusTotal Flags —';
    header.style.opacity = '0.7';
    reasonsList.appendChild(header);

    flaggedEngines.forEach(engine => {
      const li = document.createElement('li');
      li.textContent = `${engine.engine}: ${engine.category} - ${engine.result}`;
      reasonsList.appendChild(li);
    });
  }

  // ===== FEATURES =====
  const f = analysis.features || {};
  if (Object.keys(f).length) {
    const header = document.createElement('li');
    header.textContent = '— Details —';
    header.style.opacity = '0.7';
    reasonsList.appendChild(header);

    if (typeof f.url_length === 'number') {
      const li = document.createElement('li');
      li.textContent = `URL length: ${f.url_length}`;
      reasonsList.appendChild(li);
    }
    if (typeof f.domain_age_days === 'number') {
      const li = document.createElement('li');
      li.textContent = `Domain age: ${f.domain_age_days} days`;
      reasonsList.appendChild(li);
    }
    if (typeof f.dot_count === 'number') {
      const li = document.createElement('li');
      li.textContent = `Dot count (subdomains): ${f.dot_count}`;
      reasonsList.appendChild(li);
    }
  }

  // ===== SHORT URL INFO =====
  const shortUrlInfo = analysis.short_url_info || {};
  if (shortUrlInfo.is_shortened) {
    const li = document.createElement('li');
    li.textContent = `Shortened URL detected (Provider: ${shortUrlInfo.provider})`;
    reasonsList.appendChild(li);
  }

  // Handle "original" button
  if (analysis.original_url && typeof analysis.original_url === 'string') {
    openOriginalBtn.disabled = false;
    openOriginalBtn.onclick = () => window.open(analysis.original_url, '_blank', 'noopener');
  }

  resultBox.classList.remove('hidden');

  // ===== RAW JSON PANEL =====
  jsonOutputWrapper.classList.remove('hidden');
  jsonOutput.textContent = JSON.stringify(analysis, null, 2);
  toggleJsonBtn.onclick = () => {
    jsonOutput.classList.toggle('hidden');
    toggleJsonBtn.textContent = jsonOutput.classList.contains('hidden')
      ? "📂 Show Raw JSON"
      : "📂 Hide Raw JSON";
  };

  // Speak verdict
  let speech;
  switch (verdict) {
    case 'legitimate': speech = 'This is a legitimate website'; break;
    case 'fake': speech = 'This is a fake website'; break;
    case 'scam': speech = 'This is a scam website'; break;
    case 'phishing': speech = 'This is a phishing site'; break;
    default: speech = 'Unable to determine website type'; break;
  }
  speak(speech);

  // Update dashboard after verdict
  updateDashboard(verdict);
}

analyzeBtn.addEventListener('click', analyze);
urlInput.addEventListener('keydown', e => { if (e.key === 'Enter') analyze(); });
speakBtn.addEventListener('click', () => {
  const txt = verdictText.textContent.trim().toLowerCase();
  let speech;
  switch (txt) {
    case 'legitimate': speech = 'This is a legitimate website'; break;
    case 'fake': speech = 'This is a fake website'; break;
    case 'scam': speech = 'This is a scam website'; break;
    case 'phishing': speech = 'This is a phishing site'; break;
    default: speech = 'Unable to determine website type'; break;
  }
  speak(speech);
});

// ====== Chart.js Dashboard Setup ======
const ctxPie = document.getElementById('pieChart')?.getContext('2d');
const ctxBar = document.getElementById('barChart')?.getContext('2d');
const ctxLine = document.getElementById('lineChart')?.getContext('2d');

let verdictCounts = { Legitimate: 0, Phishing: 0, Scam: 0, Fake: 0, Unknown: 0 };

let pieChart, barChart, lineChart;

if (ctxPie && ctxBar && ctxLine) {
  pieChart = new Chart(ctxPie, {
    type: 'pie',
    data: {
      labels: Object.keys(verdictCounts),
      datasets: [{
        data: Object.values(verdictCounts),
        backgroundColor: ['#30d158', '#ff453a', '#ffd60a', '#6ee7ff', '#8a8a8a']
      }]
    }
  });

  barChart = new Chart(ctxBar, {
    type: 'bar',
    data: {
      labels: Object.keys(verdictCounts),
      datasets: [{
        label: 'URL Classification Count',
        data: Object.values(verdictCounts),
        backgroundColor: ['#30d158', '#ff453a', '#ffd60a', '#6ee7ff', '#8a8a8a']
      }]
    }
  });

  lineChart = new Chart(ctxLine, {
    type: 'line',
    data: {
      labels: [],
      datasets: [{
        label: 'Detections Over Time',
        data: [],
        borderColor: '#6ee7ff',
        fill: false,
        tension: 0.2
      }]
    }
  });
}

function updateDashboard(verdict) {
  const key = verdict.charAt(0).toUpperCase() + verdict.slice(1);
  if (verdictCounts[key] !== undefined) {
    verdictCounts[key]++;
  } else {
    verdictCounts.Unknown++;
  }

  if (pieChart && barChart && lineChart) {
    pieChart.data.datasets[0].data = Object.values(verdictCounts);
    barChart.data.datasets[0].data = Object.values(verdictCounts);
    pieChart.update();
    barChart.update();

    const timestamp = new Date().toLocaleTimeString();
    lineChart.data.labels.push(timestamp);
    lineChart.data.datasets[0].data.push(Object.values(verdictCounts).reduce((a, b) => a + b, 0));
    lineChart.update();
  }
}
