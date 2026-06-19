const complaints = [
  {
    id:1,
    name:'Rahul',
    city:'Delhi',
    category:'Phishing',
    desc:'Suspicious email',
    status:'Pending',
    investigator:'Rajesh'
  },

  {
    id:2,
    name:'Aman',
    city:'Mumbai',
    category:'Fraud',
    desc:'UPI Scam',
    status:'Investigating',
    investigator:'Suyash'
  }
];

function navigate(page, el){

  document.querySelectorAll('.nav-item')
    .forEach(item => item.classList.remove('active'));

  el.classList.add('active');

  document.querySelectorAll('.page')
    .forEach(p => p.classList.remove('active'));

  document.getElementById('page-' + page)
    .classList.add('active');
}

function renderDashboard(){

  document.getElementById('total-count').textContent =
    complaints.length;

  document.getElementById('review-count').textContent =
    complaints.filter(c => c.status === 'Under Review').length;

  document.getElementById('invest-count').textContent =
    complaints.filter(c => c.status === 'Investigating').length;

  document.getElementById('resolved-count').textContent =
    complaints.filter(c => c.status === 'Resolved').length;

  document.getElementById('dashboard-table').innerHTML =
    complaints.map(c => `
      <tr>
        <td>${c.id}</td>
        <td>${c.name}</td>
        <td>${c.city}</td>
        <td>${c.category}</td>
        <td>${c.desc}</td>
        <td>${c.status}</td>
        <td>${c.investigator}</td>
      </tr>
    `).join('');

  renderComplaintsTable(complaints);
}
function sendEmailAlert(user) {

  alert(
    'Email Alert Sent To ' + user
  );

}

function renderComplaintsTable(data){

    let generatedOTP = '';

function sendOTP() {

  const email =
    document.getElementById(
      'adminEmail'
    ).value;

  if (!email) {

    alert('Enter email first');

    return;

  }

  generatedOTP =
    Math.floor(
      100000 + Math.random() * 900000
    ).toString();

  alert(
    'OTP Sent: ' + generatedOTP
  );

  console.log(
    'OTP:', generatedOTP
  );

}

function verifyOTP() {

  const enteredOTP =
    document.getElementById(
      'otpInput'
    ).value;

  if (enteredOTP === generatedOTP) {

    alert('OTP Verified');

    document.getElementById(
      'otpModal'
    ).style.display = 'none';

  }

  else {

    alert('Invalid OTP');

  }

}

function detectPhishing() {

  const url =
    document.getElementById(
      'phishingUrl'
    ).value.toLowerCase();

  const result =
    document.getElementById(
      'phishingResult'
    );

  const suspiciousKeywords = [

    'login',

    'verify',

    'bank',

    'free',

    'bonus',

    'secure',

    'update',

    'paypal',

    'crypto'

  ];

  let score = 0;

  suspiciousKeywords.forEach(word => {

    if (url.includes(word)) {

      score++;

    }

  });

  if (
    url.includes('@')
    ||
    url.includes('bit.ly')
    ||
    url.includes('tinyurl')
  ) {

    score += 3;

  }

  if (score >= 3) {

    result.innerHTML = `

      <div style="
      background:rgba(248,81,73,0.15);
      color:#f85149;
      padding:15px;
      border-radius:10px;
      font-weight:bold;
      ">

      ⚠ High Risk Phishing URL Detected

      <br><br>

      AI Threat Score: ${score}/10

      </div>

    `;

  }

  else {

    result.innerHTML = `

      <div style="
      background:rgba(63,185,80,0.15);
      color:#3fb950;
      padding:15px;
      border-radius:10px;
      font-weight:bold;
      ">

      ✅ URL Looks Safe

      <br><br>

      AI Threat Score: ${score}/10

      </div>

    `;

  }

}

  document.getElementById('complaints-table').innerHTML =
    data.map(c => `
      <tr>
        <td>${c.id}</td>
        <td>${c.name}</td>
        <td>${c.city}</td>
        <td>${c.category}</td>
        <td>${c.desc}</td>
        <td>${c.status}</td>
        <td>${c.investigator}</td>
      </tr>
    `).join('');
}

function filterComplaints(){

  const search =
    document.getElementById('searchInput')
    .value.toLowerCase();

  const filtered = complaints.filter(c =>
    c.name.toLowerCase().includes(search) ||
    c.category.toLowerCase().includes(search)
  );

  renderComplaintsTable(filtered);
}

window.onload = function(){

  renderDashboard();

  new Chart(document.getElementById('crimeChart'), {
    type:'pie',
    data:{
      labels:['Phishing','Fraud'],
      datasets:[{
        data:[10,20]
      }]
    }
  });

  new Chart(document.getElementById('barChart'), {
    type:'bar',
    data:{
      labels:['Jan','Feb','Mar'],
      datasets:[{
        label:'Complaints',
        data:[5,10,15]
      }]
    }
  });
function toggleDarkMode() {

 document.body.classList.toggle(
   'dark-mode'
 );

}
}

