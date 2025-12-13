import subprocess
import socket
from statistics import mean, stdev
from concurrent.futures import ThreadPoolExecutor, as_completed
from .network_cache import cache

def check_internet():
    """Check basic internet connectivity with caching."""
    # Check cache first
    cached = cache.get('internet_check')
    if cached is not None:
        return cached
        
    try:
        # Try multiple reliable hosts with very short timeouts
        hosts = [
            ("8.8.8.8", 53),      # Google DNS
            ("1.1.1.1", 53),      # Cloudflare DNS
            ("208.67.222.222", 53) # OpenDNS
        ]
        
        success = False
        for host, port in hosts:
            try:
                # Set timeout to 1 second for faster detection
                sock = socket.create_connection((host, port), timeout=1)
                sock.close()
                success = True
                break
            except (socket.timeout, socket.error, OSError):
                continue
        
        if not success:
            # Try HTTP check as backup
            try:
                socket.create_connection(("www.google.com", 80), timeout=1).close()
                success = True
            except (socket.timeout, socket.error, OSError):
                pass
                
        cache.set('internet_check', success)
        return success
        
    except Exception as e:
        print(f"Error checking internet: {str(e)}")
        cache.set('internet_check', False)
        return False

def ping_target(target):
    """Execute a single ping and return the result."""
    try:
        output = subprocess.check_output(
            ["ping", "-n", "1", "-w", "1000", target],
            universal_newlines=True,
            stderr=subprocess.STDOUT,
            timeout=2
        )
        
        if "bytes=32" in output and "time=" in output:
            # For Windows, the time is after "time=" and before "ms"
            time_parts = output.split("time=")
            if len(time_parts) > 1:
                time_str = time_parts[1].split("ms")[0].strip()
                try:
                    return float(time_str)
                except ValueError:
                    return None
        elif "Request timed out" in output or "Destination host unreachable" in output:
            return None
    except subprocess.TimeoutExpired:
        return None
    except subprocess.CalledProcessError:
        return None
    except Exception as e:
        print(f"Error in ping_target: {str(e)}")
        return None
    return None

def measure_connection(samples=10, target="8.8.8.8"):  # Increased samples for better accuracy
    """Measure current network connection quality using parallel pings."""
    # Quick connection check
    if not check_internet():
        result = {
            'connected': False,
            'latency': None,
            'jitter': None,
            'packet_loss': 100.0,
            'speed_rating': 'disconnected'
        }
        return result  # Don't cache disconnected state
        
    # Check cache
    cached = cache.get('connection_metrics')
    if cached is not None:
        # Verify connection again before using cached value
        if check_internet():
            return cached
        cache.clear()  # Clear cache if connection lost

    # Run pings in parallel
    times = []
    with ThreadPoolExecutor(max_workers=samples) as executor:
        futures = [executor.submit(ping_target, target) for _ in range(samples)]
        results = [f.result() for f in as_completed(futures)]
        
    # Process results
    times = [t for t in results if t is not None]
    lost_packets = len(results) - len(times)
    
    # Calculate metrics
    if not times:  # All packets lost
        return {
            'connected': True,
            'latency': None,
            'jitter': None,
            'packet_loss': 100.0,
            'speed_rating': 'poor'
        }
    
    packet_loss = (lost_packets / samples) * 100.0
    avg_latency = mean(times)
    
    # Calculate jitter (variation in latency)
    jitter = stdev(times) if len(times) > 1 else 0.0
    
    # Determine speed rating
    if (avg_latency < 50 and packet_loss < 1 and jitter < 20):
        speed_rating = 'excellent'
    elif (avg_latency < 100 and packet_loss < 2 and jitter < 30):
        speed_rating = 'good'
    elif (avg_latency < 200 and packet_loss < 5 and jitter < 50):
        speed_rating = 'fair'
    else:
        speed_rating = 'poor'
        
    return {
        'connected': True,
        'latency': avg_latency,
        'jitter': jitter,
        'packet_loss': packet_loss,
        'speed_rating': speed_rating
    }

def get_network_info():
    """Get comprehensive network connection information with caching."""
    # Check cache first
    cached = cache.get('network_info')
    if cached is not None:
        # Double-check internet if cache shows connected
        if cached.get('status') == 'connected' and not check_internet():
            cache.clear()  # Force cache refresh
            cached = None
        else:
            return cached

    # First verify we have a network adapter with an IP
    import socket
    try:
        # Try to get local IP - this will fail if no network adapter is connected
        socket.gethostbyname(socket.gethostname())
        # Verify internet connectivity
        if not check_internet():
            result = {
                'status': 'disconnected',
                'metrics': None,
                'message': '🔌 Network Unavailable — No internet connectivity detected'
            }
            cache.set('network_info', result)
            return result
    except:
        result = {
            'status': 'disconnected',
            'metrics': None,
            'message': '❌ Network Interface Error — No active network connection detected'
        }
        cache.set('network_info', result)
        return result
    
    # Now check actual connection and measure metrics
    metrics = measure_connection()
    
    if not metrics['connected']:
        return {
            'status': 'disconnected',
            'metrics': None,
            'message': 'No internet connection available'
        }
    
    if metrics['latency'] is None:
        return {
            'status': 'error',
            'metrics': None,
            'message': '⚠️ Network Degraded — Severe performance issues detected'
        }
    
    # More strict speed rating based on all metrics
    if (metrics['latency'] < 30 and 
        metrics['packet_loss'] < 0.1 and 
        metrics['jitter'] < 10):
        speed_rating = 'excellent'
    elif (metrics['latency'] < 50 and 
          metrics['packet_loss'] < 1 and 
          metrics['jitter'] < 20):
        speed_rating = 'good'
    elif (metrics['latency'] < 100 and 
          metrics['packet_loss'] < 2 and 
          metrics['jitter'] < 30):
        speed_rating = 'fair'
    else:
        speed_rating = 'poor'
    
    metrics['speed_rating'] = speed_rating
    result = {
        'status': 'connected',
        'metrics': metrics,
        'message': f'Network Status: {speed_rating.title()} — ' + {
            'excellent': '✨ Optimal performance for all operations',
            'good': '✅ Good performance for most operations',
            'fair': '⚠️ Limited performance, some operations may be affected',
            'poor': '❌ Poor performance, operations may be unreliable'
        }.get(speed_rating, 'Unknown status')
    }
    cache.set('network_info', result)
    return result
