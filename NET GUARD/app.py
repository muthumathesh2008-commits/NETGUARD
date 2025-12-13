from flask import Flask, request, jsonify, render_template, Response
import pickle
import pandas as pd
import threading
import time
import logging
import socket
from datetime import datetime
from utiles.ping_tool import get_network_info, measure_connection
from utiles.network_cache import cache  # Import cache for background updates
import json
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "secret of netguard2025!")


def check_internet(host="8.8.8.8", port=53, timeout=3):
    """Check if internet is available by trying to connect to Google's DNS."""
    try:
        socket.setdefaulttimeout(timeout)
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect((host, port))
        return True
    except socket.error:
        return False

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Load model once at startup; guard with try/except to give a clearer error if missing
try:
    with open('failure_predictor.pkl', 'rb') as f:
        model = pickle.load(f)
except Exception as e:
    # keep model as None and print an informative message; app can still start
    model = None
    print(f"Warning: could not load model: {e}")

# Initialize latest_result as a global variable
latest_result = None

def init_latest_result():
    """Initialize or reset the latest_result global variable"""
    global latest_result
    latest_result = {
        'failure_risk': None,
        'metrics': None,
        'timestamp': None,
        'safety': {
            'score': 0,
            'is_safe': False,
            'message': 'Initializing...',
            'applicability': 'not_allowed',
            'applicability_message': 'Checking network status...'
        },
        'network_info': {
            'status': 'unknown',
            'message': 'Initializing connection check...',
            'metrics': None
        }
    }

# Initialize latest_result
init_latest_result()

def background_network_update():
    """Background thread to update network metrics."""
    global latest_result
    while True:
        try:
            # Clear cache to force fresh measurements
            cache.clear()
            
            # Get fresh network info
            network_info = get_network_info()
            print("Background thread - Network info:", network_info)
            
            metrics = network_info.get('metrics', {})
            
            # Update timestamp first
            current_time = datetime.now().isoformat()
            latest_result['timestamp'] = current_time
            
            # Always update network_info in latest_result
            latest_result['network_info'] = network_info

            # Handle disconnected state
            if network_info.get('status') == 'disconnected':
                latest_result.update({
                    'metrics': None,
                    'timestamp': current_time,
                    'safety': {
                        'is_safe': False,
                        'message': 'Network is disconnected',
                        'score': 0,
                        'applicability': 'not_allowed',
                        'applicability_message': '🔌 Network Disconnected — Please check your internet connection'
                    }
                })
                time.sleep(2)
                continue
            
            if metrics:
                # Update metrics if available
                latest_result.update({
                    'metrics': metrics,
                    'timestamp': datetime.now().isoformat()
                })
                
                # Predict risk if model is available
                if model is not None and all(k in metrics for k in ['latency', 'packet_loss', 'jitter']):
                    try:
                        features_data = [
                            metrics['latency'],
                            metrics['packet_loss'],
                            metrics['jitter'],
                            1  # default device count
                        ]
                        feature_names = ['latency', 'packet_loss', 'jitter', 'device_count']
                        features_df = pd.DataFrame([features_data], columns=feature_names)
                        prediction = model.predict(features_df)[0]
                        latest_result['failure_risk'] = bool(prediction)
                    except Exception as e:
                        print(f"Warning: prediction failed in background update: {e}")
                        pass
                
                # Update safety information
                is_safe, safety_message = is_network_safe(metrics)
                safety_score = get_network_safety_score(metrics)
                
                # Get network status
                network_status = network_info.get('status', 'unknown')
                
                if network_status == 'disconnected':
                    applicability = 'not_allowed'
                    applicability_message = '🔌 Network Disconnected — Please check your internet connection'
                elif network_status == 'error':
                    applicability = 'not_allowed'
                    applicability_message = '⚠️ Network Error — Unable to assess connection quality'
                elif safety_score >= 80.0:
                    applicability = 'allowed'
                    applicability_message = '✅ Excellent Connection — Network is optimal for secure transactions'
                elif safety_score >= 60.0:
                    applicability = 'caution'
                    applicability_message = '⚠️ Limited Connection — Proceed with caution, network performance is degraded'
                else:
                    applicability = 'not_allowed'
                    applicability_message = '❌ Poor Connection — Network conditions are unsuitable for transactions'
                
                latest_result['safety'] = {
                    'is_safe': is_safe,
                    'message': safety_message,
                    'score': safety_score,
                    'applicability': applicability,
                    'applicability_message': applicability_message
                }
        except Exception as e:
            print(f"Error in background update: {e}")
            pass
            
        time.sleep(2)

# Start background thread
update_thread = threading.Thread(target=background_network_update, daemon=True)
update_thread.start()

def is_network_safe(metrics):
    """Evaluate if network conditions are safe for sensitive operations."""
    if not metrics:
        return False, "No network data available"

    # Define safety thresholds
    THRESHOLDS = {
        'latency': 200.0,  # ms
        'packet_loss': 2.0,  # %
        'jitter': 50.0  # ms
    }

    # Check against thresholds
    if metrics.get('latency', 0) > THRESHOLDS['latency']:
        return False, f"High latency ({metrics['latency']:.1f}ms)"
    if metrics.get('packet_loss', 0) > THRESHOLDS['packet_loss']:
        return False, f"Significant packet loss ({metrics['packet_loss']:.1f}%)"
    if metrics.get('jitter', 0) > THRESHOLDS['jitter']:
        return False, f"Network instability (jitter: {metrics['jitter']:.1f}ms)"

    return True, "Network conditions are stable"

def get_network_safety_score(metrics):
    """Return a 0-100 safety score from metrics."""
    if not metrics:
        return 0.0

    THRESHOLDS = {
        'latency': 200.0,
        'packet_loss': 2.0,
        'jitter': 50.0
    }
    
    latency_score = max(0.0, 100.0 - (metrics.get('latency', 0.0) / THRESHOLDS['latency']) * 100.0)
    loss_score = max(0.0, 100.0 - (metrics.get('packet_loss', 0.0) / THRESHOLDS['packet_loss']) * 100.0)
    jitter_score = max(0.0, 100.0 - (metrics.get('jitter', 0.0) / THRESHOLDS['jitter']) * 100.0)

    score = (latency_score * 0.4) + (loss_score * 0.4) + (jitter_score * 0.2)
    return round(float(score), 1)

@app.route('/')
def home():
    global latest_result
    try:
        network_info = get_network_info()
        logger.info("Home route - Network info: %s", network_info)
        
        connection = measure_connection()
        logger.info("Home route - Connection metrics: %s", connection)
        
        if connection.get('connected') and connection.get('latency') is not None:
            latest_result['metrics'] = connection
            
        latest_result['network_info'] = network_info
        
        try:
            return render_template('index.html', network_info=network_info, initial_data=latest_result)
        except Exception as template_error:
            logger.error("Template rendering error: %s", str(template_error))
            return f"Error rendering template: {str(template_error)}", 500
    except Exception as e:
        logger.error("Error in home route: %s", str(e))
        return f"Application error: {str(e)}", 500

@app.route('/dashboard')
def dashboard():
    global latest_result
    try:
        network_info = get_network_info()
        connection = measure_connection()
        
        if connection.get('connected') and connection.get('latency') is not None:
            latest_result['metrics'] = connection
        latest_result['network_info'] = network_info
        
        return render_template('dashboard.html', network_info=network_info, initial_data=latest_result)
    except Exception as e:
        logger.error("Error in dashboard route: %s", str(e))
        return render_template('dashboard.html', network_info={}, initial_data={})

@app.route('/predict', methods=['POST'])
def predict():
    global latest_result
    
    if model is None:
        fallback_model = True
    else:
        fallback_model = False

    data = request.get_json() or {}
    try:
        metrics = {
            'latency': float(data['latency']),
            'packet_loss': float(data['packet_loss']),
            'jitter': float(data['jitter']),
            'device_count': float(data['device_count'])
        }
    except Exception as e:
        return jsonify({'error': f'invalid input: {e}'}), 400

    try:
        if fallback_model:
            safety_score = get_network_safety_score(metrics)
            prediction = 1 if safety_score < 60.0 else 0
        else:
            feature_names = ['latency', 'packet_loss', 'jitter', 'device_count']
            features_data = [
                metrics['latency'],
                metrics['packet_loss'],
                metrics['jitter'],
                metrics['device_count']
            ]
            features_df = pd.DataFrame([features_data], columns=feature_names)
            prediction = model.predict(features_df)[0]
    except Exception as e:
        return jsonify({'error': f'prediction failed: {e}'}), 500

    is_safe, safety_message = is_network_safe(metrics)
    safety_score = get_network_safety_score(metrics)

    # Get network status from network_info
    network_status = latest_result.get('network_info', {}).get('status', 'unknown')
    
    if network_status == 'disconnected':
        applicability = 'not_allowed'
        applicability_message = '🔌 Network Disconnected — Please check your internet connection'
    elif network_status == 'error':
        applicability = 'not_allowed'
        applicability_message = '⚠️ Network Error — Unable to assess connection quality'
    elif safety_score >= 80.0:
        applicability = 'allowed'
        applicability_message = '✅ Excellent Connection — Network is optimal for secure transactions'
    elif safety_score >= 60.0:
        applicability = 'caution'
        applicability_message = '⚠️ Limited Connection — Proceed with caution, network performance is degraded'
    else:
        applicability = 'not_allowed'
        applicability_message = '❌ Poor Connection — Network conditions are unsuitable for transactions'

    latest_result.update({
        'failure_risk': bool(prediction),
        'metrics': metrics,
        'timestamp': datetime.now().isoformat(),
        'safety': {
            'is_safe': is_safe,
            'message': safety_message,
            'score': safety_score,
            'applicability': applicability,
            'applicability_message': applicability_message
        }
    })
    
    return jsonify(latest_result)

@app.route('/latest', methods=['POST', 'GET'])
def latest():
    global latest_result
    try:
        if request.method == 'POST':
            latest_result.update(request.get_json() or {})
            return jsonify({'status': 'updated'})
        
        try:
            network_info = get_network_info()
        except Exception as e:
            logger.error("Error getting network info: %s", str(e))
            network_info = {
                'status': 'error',
                'message': '⚠️ Connection Issue — Unable to assess network status. Please verify your internet connection.',
                'metrics': {
                    'latency': 0,
                    'packet_loss': 0,
                    'jitter': 0,
                    'speed_rating': 'disconnected'
                }
            }

        latest_result['network_info'] = network_info

        # Handle disconnected state
        if network_info.get('status') == 'disconnected':
            latest_result['metrics'] = None
        elif not latest_result.get('metrics'):
            latest_result['metrics'] = network_info.get('metrics', {})

        metrics = latest_result.get('metrics', {})
        if isinstance(metrics, dict):
            for key in ('latency', 'packet_loss', 'jitter'):
                try:
                    value = metrics.get(key)
                    metrics[key] = float(value) if value is not None else 0
                except (ValueError, TypeError):
                    metrics[key] = 0
            
            if 'speed_rating' not in metrics:
                latency = metrics.get('latency', 0)
                packet_loss = metrics.get('packet_loss', 0)
                jitter = metrics.get('jitter', 0)
                
                if not check_internet():
                    metrics['speed_rating'] = 'disconnected'
                elif latency < 50 and packet_loss < 1 and jitter < 20:
                    metrics['speed_rating'] = 'excellent'
                elif latency < 100 and packet_loss < 2 and jitter < 30:
                    metrics['speed_rating'] = 'good'
                elif latency < 200 and packet_loss < 5 and jitter < 50:
                    metrics['speed_rating'] = 'fair'
                else:
                    metrics['speed_rating'] = 'poor'
            
            latest_result['metrics'] = metrics

        logger.info("Latest result: %s", latest_result)
        return jsonify(latest_result)
    
    except Exception as e:
        logger.error("Error in /latest endpoint: %s", str(e))
        return jsonify({
            'status': 'error',
            'message': '⚠️ Service Error — Unable to process network status',
            'network_info': {
                'status': 'error',
                'message': '⚠️ Connection Issue — Service temporarily unavailable',
                'metrics': {
                    'latency': 0,
                    'packet_loss': 0,
                    'jitter': 0,
                    'speed_rating': 'disconnected'
                }
            },
            'metrics': {
                'latency': 0,
                'packet_loss': 0,
                'jitter': 0,
                'speed_rating': 'disconnected'
            }
        }), 500

@app.route('/stream')
def stream():
    """Server-sent events endpoint for real-time updates."""
    def generate():
        while True:
            data = f"data: {jsonify(latest_result).get_data(as_text=True)}\n\n"
            yield data
            time.sleep(2)
    
    return Response(generate(), mimetype='text/event-stream')

@app.route('/traffic')
def traffic_monitor():
    try:
        return render_template('tools/traffic.html', network_info=get_network_info(), initial_data=latest_result)
    except Exception as e:
        logger.error("Error in traffic route: %s", str(e))
        return render_template('tools/traffic.html', network_info={}, initial_data={})

@app.route('/failures')
def failure_monitor():
    try:
        return render_template('tools/failures.html', network_info=get_network_info(), initial_data=latest_result)
    except Exception as e:
        logger.error("Error in failures route: %s", str(e))
        return render_template('tools/failures.html', network_info={}, initial_data={})

def check_endpoint_health(endpoint):
    """Check the health of an endpoint by simulating response time."""
    start_time = time.time()
    try:
        # Simulate endpoint behavior with meaningful response times
        if endpoint == '/api/pay':
            time.sleep(0.1)  # Fast and healthy - 100ms
            return {
                'status': 'healthy',
                'response_time': time.time() - start_time,
                'message': 'Payment system responding quickly'
            }
        elif endpoint == '/api/balance':
            time.sleep(0.8)  # Deliberately slow - 800ms
            return {
                'status': 'slow',
                'response_time': time.time() - start_time,
                'message': 'Balance checks are delayed'
            }
        elif endpoint == '/api/notify':
            time.sleep(0.2)  # Quick response for notifications
            return {
                'status': 'healthy',
                'response_time': time.time() - start_time,
                'message': 'Notification system active'
            }
        return {
            'status': 'unknown',
            'response_time': None,
            'message': 'Unknown endpoint'
        }
    except Exception as e:
        return {
            'status': 'error',
            'response_time': time.time() - start_time,
            'message': 'Service error: ' + str(e)
        }

@app.route('/api/endpoints/health')
def get_endpoints_health():
    """Get health status of all monitored endpoints."""
    endpoints = ['/api/pay', '/api/balance', '/api/notify']
    results = {}
    last_checked = datetime.now().isoformat()
    for endpoint in endpoints:
        health = check_endpoint_health(endpoint)
        # convert to ms. If endpoint reported an error, don't show a misleading 0ms value
        raw_rt = health.get('response_time', 0)
        response_ms = round(raw_rt * 1000, 1) if raw_rt is not None else None
        if health.get('status') == 'error' or (response_ms is not None and response_ms <= 0):
            response_ms = None
        # concise short label for UI badges
        short_label = {
            'healthy': 'Ready',
            'slow': 'Slow',
            'error': 'Unavailable',
            'unknown': 'Unknown'
        }.get(health['status'], 'Unknown')

        results[endpoint] = {
            'status': health['status'],
            'response_time': response_ms,
            'short_label': short_label,
            # Use the message directly from the health check if available
            'message': health.get('message') or {
                'healthy': 'Ready — accepts requests',
                'slow': 'Slow — responses may be delayed',
                'error': 'Service unavailable',
                'unknown': 'Status unknown'
            }.get(health['status'], 'Status unknown')
        }
    return jsonify({'last_checked': last_checked, 'endpoints': results})

@app.route('/endpoints')
def endpoint_status():
    try:
        # Get initial endpoint health
        endpoints_health = {}
        try:
            for endpoint in ['/api/pay', '/api/balance', '/api/notify']:
                health = check_endpoint_health(endpoint)
                endpoints_health[endpoint] = {
                    'status': health['status'],
                    'response_time': round(health.get('response_time', 0) * 1000, 1),
                    'message': {
                        'healthy': 'Healthy',
                        'slow': 'Slow Response',
                        'error': f"Error: {health.get('error', 'Unknown error')}",
                        'unknown': 'Status Unknown'
                    }.get(health['status'], 'Unknown Status')
                }
        except Exception as e:
            logger.error(f"Error checking endpoints: {str(e)}")
            endpoints_health = {}

        return render_template(
            'tools/endpoint.html',
            network_info=get_network_info(),
            initial_data=latest_result,
            endpoints=endpoints_health
        )
    except Exception as e:
        logger.error("Error in endpoints route: %s", str(e))
        return render_template('tools/endpoint.html', network_info={}, initial_data={}, endpoints={})

@app.route('/latency')
def latency_analysis():
    try:
        return render_template('tools/latency.html', network_info=get_network_info(), initial_data=latest_result)
    except Exception as e:
        logger.error("Error in latency route: %s", str(e))
        return render_template('tools/latency.html', network_info={}, initial_data={})

@app.route('/alerts')
def network_alerts():
    try:
        return render_template('tools/alerts.html', network_info=get_network_info(), initial_data=latest_result)
    except Exception as e:
        logger.error("Error in alerts route: %s", str(e))
        return render_template('tools/alerts.html', network_info={}, initial_data={})


############# Wi-Fi Compare Tool: persistence and endpoints #############
WIFI_HISTORY_FILE = os.path.join(os.path.dirname(__file__), 'wifi_history.json')

def load_wifi_history():
    """Load saved wifi history from disk (returns list of entries)."""
    try:
        if os.path.exists(WIFI_HISTORY_FILE):
            with open(WIFI_HISTORY_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, list):
                    return data
    except Exception as e:
        logger.error("Failed to load wifi history: %s", e)
    return []

def save_wifi_entry(entry):
    """Append a wifi entry to history (keeps only last 10 entries)."""
    try:
        history = load_wifi_history()
        history.append(entry)
        # keep last 10
        history = history[-10:]
        with open(WIFI_HISTORY_FILE, 'w', encoding='utf-8') as f:
            json.dump(history, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        logger.error("Failed to save wifi entry: %s", e)
        return False

def compare_metrics(a, b):
    """Return comparison dict between two metric dicts a and b."""
    keys = ['latency', 'packet_loss', 'jitter']
    comp = {}
    for k in keys:
        va = a.get(k) if a else None
        vb = b.get(k) if b else None
        try:
            if va is None or vb is None:
                diff = None
            else:
                diff = round(vb - va, 2)  # positive means current (b) worse than previous (a)
        except Exception:
            diff = None
        comp[k] = {'previous': va, 'current': vb, 'diff': diff}
    return comp


@app.route('/compare')
def wifi_compare():
    try:
        return render_template('tools/compare.html', network_info=get_network_info(), initial_data=latest_result)
    except Exception as e:
        logger.error("Error in wifi_compare route: %s", str(e))
        return render_template('tools/compare.html', network_info={}, initial_data={})


@app.route('/api/wifi/save', methods=['POST'])
def api_wifi_save():
    """Save the supplied metrics (or current metrics if none supplied) as a history entry."""
    try:
        data = request.get_json() or {}
        # If no explicit data provided, use current observed network metrics
        if not data:
            net = get_network_info()
            metrics = net.get('metrics') if net else None
            ssid = net.get('ssid') if isinstance(net, dict) else None
        else:
            metrics = data.get('metrics')
            ssid = data.get('ssid')

        entry = {
            'timestamp': datetime.now().isoformat(),
            'ssid': ssid or 'unknown',
            'metrics': metrics or {}
        }
        ok = save_wifi_entry(entry)
        if not ok:
            return jsonify({'error': 'failed to save'}), 500
        return jsonify({'status': 'saved', 'entry': entry})
    except Exception as e:
        logger.error("Error in api_wifi_save: %s", str(e))
        return jsonify({'error': str(e)}), 500


@app.route('/api/wifi/history')
def api_wifi_history():
    try:
        history = load_wifi_history()
        return jsonify({'history': history})
    except Exception as e:
        logger.error("Error in api_wifi_history: %s", str(e))
        return jsonify({'history': []}), 500


@app.route('/api/wifi/compare')
def api_wifi_compare():
    """Compare latest saved wifi (previous) with current network metrics."""
    try:
        # Clear cache to force fresh measurements
        cache.clear()
        
        history = load_wifi_history()
        previous = history[-1] if history else None

        # Get fresh network info with cleared cache
        current_net = get_network_info()
        current_metrics = current_net.get('metrics') if current_net else None

        # If there is no previous saved entry, auto-save current as previous and return message
        if not previous:
            entry = {
                'timestamp': datetime.now().isoformat(),
                'ssid': current_net.get('ssid') if isinstance(current_net, dict) else 'unknown',
                'metrics': current_metrics or {}
            }
            save_wifi_entry(entry)
            return jsonify({'status': 'only_one', 'message': 'No previous Wi-Fi saved; saved current as baseline.', 'baseline': entry, 'current': {'metrics': current_metrics, 'network_info': current_net}})

        comparison = compare_metrics(previous.get('metrics', {}), current_metrics or {})

        # Build a human-friendly verdict
        verdict = 'No internet'
        if current_net.get('status') == 'disconnected' or not current_metrics:
            verdict = 'No internet connection (current)'
        else:
            # simple heuristic: if two or more metrics worse by threshold, mark worse
            worse_count = 0
            if comparison['latency']['diff'] is not None and comparison['latency']['diff'] > 50:
                worse_count += 1
            if comparison['packet_loss']['diff'] is not None and comparison['packet_loss']['diff'] > 1.0:
                worse_count += 1
            if comparison['jitter']['diff'] is not None and comparison['jitter']['diff'] > 20:
                worse_count += 1

            if worse_count >= 2:
                verdict = '❌ Performance Drop — Current Wi-Fi is significantly slower than baseline'
            elif worse_count == 1:
                verdict = '⚠️ Minor Change — Slight decrease in performance from baseline'
            else:
                verdict = '✨ Good News — Your current Wi-Fi is similar or better than the baseline'

        return jsonify({'status': 'ok', 'previous': previous, 'current': {'metrics': current_metrics, 'network_info': current_net}, 'comparison': comparison, 'verdict': verdict})
    except Exception as e:
        logger.error("Error in api_wifi_compare: %s", str(e))
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(debug=True)