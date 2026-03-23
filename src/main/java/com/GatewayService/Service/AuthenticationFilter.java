package com.GatewayService.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import com.GatewayService.Utils.JwtUtil;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

@Slf4j
@Component
public class AuthenticationFilter implements GlobalFilter {

	private static final List<String> openEndPoints = List.of("/user", "/driver");

	@Autowired
	JwtUtil jwtUtil;

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
		log.info("Entering authenication filter");
		if (exchange.getRequest().getMethod() == HttpMethod.OPTIONS) {
			return chain.filter(exchange);
		}
		String path = exchange.getRequest().getURI().getPath();
		log.info("Path fetched from request body: {}", path);
		if (openEndPoints.stream().anyMatch(path::startsWith)) {
			log.info("Path is for openEndPoints hence bypassing authentication for: ", path);
			return chain.filter(exchange);
		}
		log.info("Path is other than openEndPoints hence proceeding for authentication for: ", path);
		String authHeader = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
		if (Objects.isNull(authHeader) || !authHeader.startsWith("Bearer ")) {
			exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
			return exchange.getResponse().setComplete();
		}
		String token = authHeader.substring(7);
		Jws<Claims> jws = jwtUtil.validateToken(token);
		if (Objects.isNull(jws)) {
			log.error("Token validation failed");
			throw new JwtException("Unauthorized access");
		}
		log.info("Token validation is successfull");
		Claims claims = jws.getPayload();
		log.info("Extracted Claims:{}", claims);
		Map<String, String> claimsMap = new HashMap<>();
		claimsMap.put("username", claims.get("username").toString());
		claimsMap.put("name", claims.get("name").toString());
		claimsMap.put("email", claims.get("email").toString());
		claimsMap.put("phone", claims.get("phone").toString());
		claimsMap.put("role", claims.get("role").toString());
		log.info("ClaimsMap:{}", claimsMap);
		ServerWebExchange serverWebExchange = exchange.mutate().request(builder -> builder.headers(httpHeaders -> {
			claimsMap.forEach(httpHeaders::add);
		})).build();
		log.info("ServerWebExchange:{}", serverWebExchange);
		return chain.filter(serverWebExchange);
	}

}
