"""Network measurement caching module."""
import time

class NetworkCache:
    """Simple cache for network measurements."""
    def __init__(self, ttl=5):  # 5 second TTL to match refresh interval
        self.cache = {}
        self.ttl = ttl
        self._last_check = 0
    
    def get(self, key):
        """Get cached value if not expired."""
        current_time = time.time()
        
        # Force refresh if we haven't checked recently
        if current_time - self._last_check > self.ttl:
            self.clear()
            self._last_check = current_time
            return None
            
        if key in self.cache:
            value, timestamp = self.cache[key]
            # If the value indicates a disconnected state, don't cache it
            if isinstance(value, dict) and value.get('status') == 'disconnected':
                return None
            # Otherwise check TTL
            elif current_time - timestamp < self.ttl:
                return value
            del self.cache[key]
        return None
    
    def clear(self):
        """Clear all cached values."""
        self.cache.clear()
        self._last_check = time.time()
    
    def set(self, key, value):
        """Cache value with current timestamp."""
        # Don't cache disconnected or error states
        if isinstance(value, dict) and (value.get('status') in ['disconnected', 'error'] or value.get('metrics') is None):
            self.clear()  # Clear all cached data on disconnect/error
            return
        self.cache[key] = (value, time.time())

# Global cache instance
cache = NetworkCache()