import { useState } from 'react';
import './App.css';

function App() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const analyzeEmail = async () => {
    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const response = await fetch('http://127.0.0.1:8000/analyze-sample');
      if (!response.ok) throw new Error('Server error');
      const data = await response.json();
      setResult(data);
    } catch (err) {
      setError('Failed to analyze email. Is the backend running?');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: '700px', margin: '40px auto', fontFamily: 'sans-serif' }}>
      <h1>Phishing Analysis Dashboard</h1>
      <button onClick={analyzeEmail} disabled={loading} style={{ padding: '10px 20px', fontSize: '16px' }}>
        {loading ? 'Analyzing... (can take up to 90s)' : 'Analyze Sample Email'}
      </button>

      {error && <p style={{ color: 'red' }}>{error}</p>}

      {result && (
        <div style={{ marginTop: '30px', border: '1px solid #ccc', borderRadius: '8px', padding: '20px' }}>
          <h2>Results</h2>
          <p><strong>Sender:</strong> {result.sender}</p>
          <p><strong>Subject:</strong> {result.subject}</p>

          <h3>URLs Found</h3>
          <ul>
            {result.urls_found.map((url, i) => (
              <li key={i}>{url}</li>
            ))}
          </ul>

          <h3>VirusTotal Results</h3>
          {Object.entries(result.virustotal_results).map(([url, stats]) => (
            <div key={url} style={{ marginBottom: '10px' }}>
              <p style={{ wordBreak: 'break-all' }}>{url}</p>
              <p style={{ color: stats.malicious > 0 ? 'red' : 'green', fontWeight: 'bold' }}>
                {stats.malicious > 0
                  ? `⚠️ ${stats.malicious} engines flagged this as malicious`
                  : '✅ No malicious detections'}
              </p>
            </div>
          ))}

          <h3>Spam Check</h3>
          <p style={{ whiteSpace: 'pre-wrap' }}>{result.spam_check}</p>

          <h3>AI Risk Summary</h3>
          <p style={{ whiteSpace: 'pre-wrap' }}>{result.ai_summary}</p>
        </div>
      )}
    </div>
  );
}

export default App;