"""
Context Analyzer для Zero Trust автентифікації.

Аналізує контекст входу користувача на основі:
- IP-адреси (відома/нова/підозріла)
- Геолокації (відстань від типових локацій)
- Часу входу (типові години активності)
- Пристрою (device fingerprint, User-Agent)

Розраховує risk_score для прийняття рішення про необхідність TOTP.
"""

from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List, Tuple
from uuid import UUID
import hashlib
import math
import re
import logging
import json

from app.core.redis import RedisClient


logger = logging.getLogger(__name__)


class ContextAnalyzer:
    """
    Аналізатор контексту для трирівневої автентифікації.
    
    Ваги факторів:
    - IP: 35%
    - Геолокація: 25%
    - Час: 20%
    - Пристрій: 20%
    
    Пороги:
    - < 0.3 - безпечний контекст
    - >= 0.6 - підозрілий контекст (вимагаємо TOTP)
    """
    
    # Ваги компонентів ризику
    WEIGHT_IP = 0.35
    WEIGHT_GEO = 0.25
    WEIGHT_TIME = 0.20
    WEIGHT_DEVICE = 0.20
    
    # Пороги ризику
    RISK_THRESHOLD_LOW = 0.3
    RISK_THRESHOLD_HIGH = 0.6
    
    # TTL для збереження історії (90 днів)
    CONTEXT_HISTORY_TTL = 90 * 24 * 60 * 60
    
    def __init__(self, redis: RedisClient):
        self.redis = redis
    
    async def analyze_context(
        self,
        user_id: UUID,
        ip_address: str = None,
        user_agent: str = None,
        device_fingerprint: str = None,
        geolocation: Dict[str, float] = None
    ) -> Dict[str, Any]:
        """
        Головний метод аналізу контексту.
        
        Returns:
            Dict з полями:
            - risk_score: float (0.0 - 1.0)
            - is_suspicious: bool
            - component_scores: Dict[str, float]
            - risk_factors: Dict[str, Any]
            - recommendations: List[str]
        """
        logger.info(f"=== CONTEXT ANALYSIS for user {user_id} ===")
        logger.info(f"IP: {ip_address}, User-Agent: {user_agent[:50] if user_agent else 'None'}...")
        
        # Аналіз компонентів
        ip_result = await self._analyze_ip(user_id, ip_address)
        geo_result = await self._analyze_geolocation(user_id, ip_address, geolocation)
        time_result = await self._analyze_time(user_id)
        device_result = await self._analyze_device(user_id, user_agent, device_fingerprint)
        
        # Розрахунок загального ризику
        risk_score = (
            ip_result["score"] * self.WEIGHT_IP +
            geo_result["score"] * self.WEIGHT_GEO +
            time_result["score"] * self.WEIGHT_TIME +
            device_result["score"] * self.WEIGHT_DEVICE
        )
        
        is_suspicious = risk_score >= self.RISK_THRESHOLD_HIGH
        
        # Збір факторів ризику
        risk_factors = {}
        if ip_result["factors"]:
            risk_factors["ip"] = ip_result["factors"]
        if geo_result["factors"]:
            risk_factors["geo"] = geo_result["factors"]
        if time_result["factors"]:
            risk_factors["time"] = time_result["factors"]
        if device_result["factors"]:
            risk_factors["device"] = device_result["factors"]
        
        # Рекомендації
        recommendations = self._generate_recommendations(
            ip_result, geo_result, time_result, device_result, is_suspicious
        )
        
        # Оновлюємо історію контексту
        await self._update_context_history(
            user_id, ip_address, user_agent, device_fingerprint, geolocation
        )
        
        result = {
            "risk_score": round(risk_score, 3),
            "is_suspicious": is_suspicious,
            "is_unknown": self._is_context_unknown(ip_result, geo_result, time_result, device_result),
            "component_scores": {
                "ip": round(ip_result["score"], 3),
                "geolocation": round(geo_result["score"], 3),
                "time": round(time_result["score"], 3),
                "device": round(device_result["score"], 3)
            },
            "risk_factors": risk_factors,
            "recommendations": recommendations
        }
        
        logger.info(f"Context analysis result: risk_score={result['risk_score']}, suspicious={is_suspicious}")
        logger.info(f"Component scores: {result['component_scores']}")
        
        return result
    
    def _is_context_unknown(
        self,
        ip_result: Dict[str, Any],
        geo_result: Dict[str, Any],
        time_result: Dict[str, Any],
        device_result: Dict[str, Any]
    ) -> bool:
        """
        Визначає чи контекст взагалі невідомий (немає історії).
        
        Returns:
            True якщо це перший вхід для цього користувача
            (немає відомих IP, локацій, патернів активності, пристроїв)
        """
        ip_unknown = ip_result.get("factors", {}).get("new_ip", False)
        geo_unknown = geo_result.get("factors", {}).get("first_location", False)
        time_no_history = time_result.get("factors", {}).get("no_history", False)
        device_new = device_result.get("factors", {}).get("new_device", False)
        
        # Контекст невідомий якщо більшість компонентів невідомі
        unknown_count = sum([ip_unknown, geo_unknown, time_no_history, device_new])
        
        return unknown_count >= 3
    
    async def _analyze_ip(self, user_id: UUID, ip_address: str) -> Dict[str, Any]:
        """Аналіз IP-адреси."""
        if not ip_address:
            return {"score": 0.5, "factors": {"missing_ip": True}}
        
        if self._is_local_ip(ip_address):
            return {"score": 0.0, "factors": {"local_ip": True}}
        
        known_ips = await self._get_known_ips(user_id)
        
        if ip_address in known_ips:
            ip_data = known_ips[ip_address]
            if ip_data.get("count", 0) >= 10:
                return {"score": 0.0, "factors": {"trusted_ip": True, "login_count": ip_data["count"]}}
            elif ip_data.get("count", 0) >= 3:
                return {"score": 0.1, "factors": {"familiar_ip": True, "login_count": ip_data["count"]}}
            else:
                return {"score": 0.2, "factors": {"recent_ip": True, "login_count": ip_data["count"]}}
        
        return {"score": 0.6, "factors": {"new_ip": True}}
    
    async def _analyze_geolocation(
        self, user_id: UUID, ip_address: str, geolocation: Dict[str, float] = None
    ) -> Dict[str, Any]:
        """Аналіз геолокації."""
        if not geolocation:
            geolocation = self._get_geolocation_from_ip(ip_address)
        
        if not geolocation:
            return {"score": 0.3, "factors": {"unknown_location": True}}
        
        known_locations = await self._get_known_locations(user_id)
        
        if not known_locations:
            return {"score": 0.2, "factors": {"first_location": True}}
        
        min_distance = float('inf')
        for loc in known_locations:
            distance = self._haversine_distance(
                geolocation["lat"], geolocation["lon"], loc["lat"], loc["lon"]
            )
            min_distance = min(min_distance, distance)
        
        # Impossible travel check
        last_login_time, last_location = await self._get_last_login_info(user_id)
        if last_login_time and last_location:
            time_diff = (datetime.utcnow() - last_login_time).total_seconds() / 3600
            distance = self._haversine_distance(
                geolocation["lat"], geolocation["lon"],
                last_location["lat"], last_location["lon"]
            )
            if time_diff > 0 and distance / time_diff > 900:
                return {"score": 1.0, "factors": {
                    "impossible_travel": True, "distance_km": round(distance, 2),
                    "time_hours": round(time_diff, 2), "speed_kmh": round(distance / time_diff, 2)
                }}
        
        if min_distance < 50:
            return {"score": 0.0, "factors": {"nearby_location": True, "distance_km": round(min_distance, 2)}}
        elif min_distance < 200:
            return {"score": 0.2, "factors": {"moderate_distance": True, "distance_km": round(min_distance, 2)}}
        elif min_distance < 500:
            return {"score": 0.5, "factors": {"far_location": True, "distance_km": round(min_distance, 2)}}
        else:
            return {"score": 0.8, "factors": {"very_far_location": True, "distance_km": round(min_distance, 2)}}
    
    async def _analyze_time(self, user_id: UUID) -> Dict[str, Any]:
        """Аналіз часу входу."""
        current_hour = datetime.utcnow().hour
        activity_pattern = await self._get_activity_pattern(user_id)
        
        if not activity_pattern:
            if 0 <= current_hour < 6:
                return {"score": 0.4, "factors": {"night_access": True, "no_history": True}}
            return {"score": 0.1, "factors": {"no_history": True}}
        
        total_logins = sum(activity_pattern.values())
        hour_logins = activity_pattern.get(str(current_hour), 0)
        
        if total_logins > 0:
            frequency = hour_logins / total_logins
            if frequency >= 0.05:
                return {"score": 0.0, "factors": {"typical_hour": True, "frequency": round(frequency, 3)}}
            elif frequency >= 0.01:
                return {"score": 0.2, "factors": {"occasional_hour": True, "frequency": round(frequency, 3)}}
            else:
                return {"score": 0.5, "factors": {"unusual_hour": True, "frequency": round(frequency, 3)}}
        
        return {"score": 0.2, "factors": {"insufficient_data": True}}
    
    async def _analyze_device(
        self, user_id: UUID, user_agent: str, device_fingerprint: str = None
    ) -> Dict[str, Any]:
        """Аналіз пристрою."""
        if not user_agent and not device_fingerprint:
            return {"score": 0.6, "factors": {"missing_device_info": True}}
        
        device_id = device_fingerprint or self._generate_device_id(user_agent)
        known_devices = await self._get_known_devices(user_id)
        
        if device_id in known_devices:
            device_data = known_devices[device_id]
            if device_data.get("count", 0) >= 5:
                return {"score": 0.0, "factors": {"trusted_device": True, "login_count": device_data["count"]}}
            else:
                return {"score": 0.1, "factors": {"known_device": True, "login_count": device_data["count"]}}
        
        if user_agent and known_devices:
            best_similarity = 0.0
            for device in known_devices.values():
                if "user_agent" in device:
                    similarity = self._user_agent_similarity(user_agent, device["user_agent"])
                    best_similarity = max(best_similarity, similarity)
            
            if best_similarity >= 0.8:
                return {"score": 0.2, "factors": {"similar_device": True, "similarity": round(best_similarity, 2)}}
            elif best_similarity >= 0.5:
                return {"score": 0.4, "factors": {"partially_similar_device": True, "similarity": round(best_similarity, 2)}}
        
        return {"score": 0.7, "factors": {"new_device": True}}
    
    # ========== Допоміжні методи ==========
    
    def _is_local_ip(self, ip: str) -> bool:
        local_prefixes = [
            "127.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
            "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
            "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
            "192.168.", "::1", "localhost"
        ]
        return any(ip.startswith(prefix) for prefix in local_prefixes)
    
    def _haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        R = 6371
        lat1_rad, lat2_rad = math.radians(lat1), math.radians(lat2)
        delta_lat, delta_lon = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
        a = math.sin(delta_lat/2)**2 + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lon/2)**2
        return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
    
    def _generate_device_id(self, user_agent: str) -> str:
        if not user_agent:
            return "unknown"
        return hashlib.md5(user_agent.encode()).hexdigest()[:16]
    
    def _user_agent_similarity(self, ua1: str, ua2: str) -> float:
        if not ua1 or not ua2:
            return 0.0
        
        def extract_components(ua: str) -> set:
            ua_lower = ua.lower()
            components = set()
            if "chrome" in ua_lower: components.add("chrome")
            elif "firefox" in ua_lower: components.add("firefox")
            elif "safari" in ua_lower: components.add("safari")
            elif "edge" in ua_lower: components.add("edge")
            if "windows" in ua_lower: components.add("windows")
            elif "mac" in ua_lower or "darwin" in ua_lower: components.add("mac")
            elif "linux" in ua_lower: components.add("linux")
            elif "android" in ua_lower: components.add("android")
            elif "iphone" in ua_lower or "ipad" in ua_lower: components.add("ios")
            if "mobile" in ua_lower: components.add("mobile")
            else: components.add("desktop")
            return components
        
        c1, c2 = extract_components(ua1), extract_components(ua2)
        if not c1 or not c2:
            return 0.0
        return len(c1 & c2) / len(c1 | c2) if c1 | c2 else 0.0
    
    def _get_geolocation_from_ip(self, ip_address: str) -> Optional[Dict[str, float]]:
        # TODO: Інтегрувати з реальним GeoIP сервісом
        return None
    
    def _generate_recommendations(
        self, ip_result: Dict, geo_result: Dict, time_result: Dict, 
        device_result: Dict, is_suspicious: bool
    ) -> List[str]:
        recommendations = []
        if ip_result["factors"].get("new_ip"):
            recommendations.append("New IP address detected")
        if geo_result["factors"].get("impossible_travel"):
            recommendations.append("Impossible travel detected - verify user identity")
        if geo_result["factors"].get("very_far_location"):
            recommendations.append("Login from unusual location")
        if time_result["factors"].get("unusual_hour"):
            recommendations.append("Login at unusual time")
        if device_result["factors"].get("new_device"):
            recommendations.append("New device detected")
        if is_suspicious:
            recommendations.append("TOTP verification required due to suspicious context")
        return recommendations
    
    # ========== Redis операції ==========
    
    async def _get_known_ips(self, user_id: UUID) -> Dict[str, Any]:
        key = f"context:ips:{user_id}"
        data = await self.redis.client.hgetall(key)
        result = {}
        for ip, value in data.items():
            try:
                result[ip] = json.loads(value)
            except:
                result[ip] = {"count": 1}
        return result
    
    async def _get_known_locations(self, user_id: UUID) -> List[Dict[str, float]]:
        key = f"context:locations:{user_id}"
        data = await self.redis.client.lrange(key, 0, -1)
        result = []
        for item in data:
            try:
                result.append(json.loads(item))
            except:
                pass
        return result
    
    async def _get_last_login_info(self, user_id: UUID) -> Tuple[Optional[datetime], Optional[Dict]]:
        time_key = f"context:last_login:{user_id}"
        loc_key = f"context:last_location:{user_id}"
        time_str = await self.redis.client.get(time_key)
        loc_str = await self.redis.client.get(loc_key)
        last_time = datetime.fromisoformat(time_str) if time_str else None
        last_loc = json.loads(loc_str) if loc_str else None
        return last_time, last_loc
    
    async def _get_activity_pattern(self, user_id: UUID) -> Dict[str, int]:
        key = f"context:activity:{user_id}"
        data = await self.redis.client.hgetall(key)
        return {k: int(v) for k, v in data.items()}
    
    async def _get_known_devices(self, user_id: UUID) -> Dict[str, Any]:
        key = f"context:devices:{user_id}"
        data = await self.redis.client.hgetall(key)
        result = {}
        for device_id, value in data.items():
            try:
                result[device_id] = json.loads(value)
            except:
                result[device_id] = {"count": 1}
        return result
    
    async def _update_context_history(
        self, user_id: UUID, ip_address: str = None, user_agent: str = None,
        device_fingerprint: str = None, geolocation: Dict[str, float] = None
    ):
        now = datetime.utcnow()
        
        # IP
        if ip_address and not self._is_local_ip(ip_address):
            ip_key = f"context:ips:{user_id}"
            ip_data = await self.redis.client.hget(ip_key, ip_address)
            if ip_data:
                try:
                    data = json.loads(ip_data)
                    data["count"] = data.get("count", 0) + 1
                    data["last_seen"] = now.isoformat()
                except:
                    data = {"count": 1, "last_seen": now.isoformat()}
            else:
                data = {"count": 1, "last_seen": now.isoformat()}
            await self.redis.client.hset(ip_key, ip_address, json.dumps(data))
            await self.redis.client.expire(ip_key, self.CONTEXT_HISTORY_TTL)
        
        # Geolocation
        if geolocation:
            loc_key = f"context:locations:{user_id}"
            await self.redis.client.lpush(loc_key, json.dumps(geolocation))
            await self.redis.client.ltrim(loc_key, 0, 9)
            await self.redis.client.expire(loc_key, self.CONTEXT_HISTORY_TTL)
            last_loc_key = f"context:last_location:{user_id}"
            await self.redis.client.set(last_loc_key, json.dumps(geolocation))
            await self.redis.client.expire(last_loc_key, self.CONTEXT_HISTORY_TTL)
        
        # Last login time
        time_key = f"context:last_login:{user_id}"
        await self.redis.client.set(time_key, now.isoformat())
        await self.redis.client.expire(time_key, self.CONTEXT_HISTORY_TTL)
        
        # Activity pattern
        activity_key = f"context:activity:{user_id}"
        await self.redis.client.hincrby(activity_key, str(now.hour), 1)
        await self.redis.client.expire(activity_key, self.CONTEXT_HISTORY_TTL)
        
        # Device
        if user_agent or device_fingerprint:
            device_id = device_fingerprint or self._generate_device_id(user_agent)
            device_key = f"context:devices:{user_id}"
            device_data = await self.redis.client.hget(device_key, device_id)
            if device_data:
                try:
                    data = json.loads(device_data)
                    data["count"] = data.get("count", 0) + 1
                    data["last_seen"] = now.isoformat()
                except:
                    data = {"count": 1, "last_seen": now.isoformat(), "user_agent": user_agent}
            else:
                data = {"count": 1, "last_seen": now.isoformat(), "user_agent": user_agent}
            await self.redis.client.hset(device_key, device_id, json.dumps(data))
            await self.redis.client.expire(device_key, self.CONTEXT_HISTORY_TTL)
