// Dashboard live data fetcher
// Periodically fetches /api/live and updates the UI
function updateLiveData() {
    fetch('/api/live')
        .then(response => response.json())
        .then(data => {
            const container = document.getElementById('live-data');
            if (!container) return;
            container.innerHTML = `
        <p><strong>Threat Score:</strong> ${data.threat_score.toFixed(2)} (${data.severity})</p>
        <p><strong>CPU Usage:</strong> ${data.cpu_usage.toFixed(1)}%</p>
        <p><strong>Memory Usage:</strong> ${data.memory_usage.toFixed(1)}%</p>
        <p><strong>File Modifications:</strong> ${data.file_mod_count}</p>
        <p><strong>Rename Count:</strong> ${data.rename_count}</p>
      `;
        })
        .catch(err => console.error('Live data fetch error:', err));
}
// Fetch every 5 seconds
setInterval(updateLiveData, 5000);
// Initial fetch
updateLiveData();
