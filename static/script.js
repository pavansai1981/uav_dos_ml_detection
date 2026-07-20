let pieChart = null;
let barChart = null;

// Design style defaults for the dashboard charts
const chartTextColors = '#9ca3af';
const chartGridLines = '#1f2937';

function updateDashboard() {
    fetch("/data")
        .then(res => res.json())
        .then(data => {
            // Update Card Counter metrics
            document.getElementById("total").textContent = data.total;
            document.getElementById("normal").textContent = data.normal;
            document.getElementById("attack").textContent = data.attack;

            // 1. Smooth In-place update for Pie Chart
            if (pieChart) {
                pieChart.data.datasets[0].data = [data.normal, data.attack];
                pieChart.update('none'); 
            } else {
                const ctxPie = document.getElementById("pieChart").getContext("2d");
                pieChart = new Chart(ctxPie, {
                    type: "pie",
                    data: {
                        labels: ["BENIGN", "ATTACK"],
                        datasets: [{
                            data: [data.normal, data.attack],
                            backgroundColor: ["#10b981", "#ef4444"],
                            borderColor: "#111827",
                            borderWidth: 2
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { 
                                position: 'bottom', 
                                labels: { color: chartTextColors, font: { family: 'Inter', size: 11 } } 
                            }
                        }
                    }
                });
            }

            // 2. Smooth In-place update for Bar Chart
            const ipLabels = Object.keys(data.top_ips);
            const ipCounts = Object.values(data.top_ips);

            if (barChart) {
                barChart.data.labels = ipLabels;
                barChart.data.datasets[0].data = ipCounts;
                barChart.update('none');
            } else {
                const ctxBar = document.getElementById("barChart").getContext("2d");
                barChart = new Chart(ctxBar, {
                    type: "bar",
                    data: {
                        labels: ipLabels,
                        datasets: [{
                            label: "Packet Count",
                            data: ipCounts,
                            backgroundColor: "#38bdf8",
                            borderRadius: 6
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            x: { grid: { color: chartGridLines }, ticks: { color: chartTextColors, font: { family: 'Inter' } } },
                            y: { grid: { color: chartGridLines }, ticks: { color: chartTextColors, font: { family: 'Inter' } } }
                        },
                        plugins: {
                            legend: { display: false }
                        }
                    }
                });
            }

            // 3. Dynamic layout rendering for the Detection Log table
            const tbody = document.querySelector("#table tbody");
            tbody.innerHTML = "";
            
            data.recent.forEach(row => {
                const isAttack = row.prediction.toUpperCase() === "ATTACK" || row.prediction.toUpperCase().includes("DOS");
                const badgeClass = isAttack ? "badge-attack" : "badge-benign";

                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td>${row.time}</td>
                    <td style="font-family: monospace; color: #38bdf8;">${row.source}</td>
                    <td style="font-family: monospace;">${row.destination}</td>
                    <td><span class="badge ${badgeClass}">${row.prediction}</span></td>
                `;
                tbody.appendChild(tr);
            });
        })
        .catch(err => console.error("Error communicating with SOC data endpoint:", err));
}

// Live ticking clock engine
function startLiveClock() {
    const clockElement = document.getElementById("live-clock");
    setInterval(() => {
        const now = new Date();
        const timeString = now.toTimeString().split(' ')[0]; 
        clockElement.textContent = `${timeString} LOCAL`;
    }, 1000);
}

// Startup initializations
startLiveClock();
updateDashboard();

// Continuous 3 second background pooling interval
setInterval(updateDashboard, 3000);