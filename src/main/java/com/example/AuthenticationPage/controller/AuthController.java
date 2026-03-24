package com.example.AuthenticationPage.controller;

import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import com.example.AuthenticationPage.dto.AuthRequest;
import com.example.AuthenticationPage.entity.Login;
import com.example.AuthenticationPage.repository.LoginRepository;
import com.example.AuthenticationPage.security.JwtUtil;

@RestController
@RequestMapping("/auth")
public class AuthController {

    @Autowired
    private LoginRepository repository;

    //  LOGIN
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody AuthRequest request) {

        Login user = repository.findByUsername(request.getUsername()).orElse(null);

        if (user == null) {
            return ResponseEntity.status(404)
                    .body(Map.of("message", "User not found. Please signup first."));
        }

        if (!user.getPassword().equals(request.getPassword())) {
            return ResponseEntity.status(401)
                    .body(Map.of("message", "Invalid credentials"));
        }

        String token = JwtUtil.generateToken(user.getUsername());

        return ResponseEntity.ok(
                Map.of(
                        "token", token,
                        "username", user.getUsername(),
                        "message", "Login successful"
                )
        );
    }

    //  SIGNUP
    @PostMapping("/signup")
    public ResponseEntity<?> signup(@RequestBody AuthRequest request) {

        if (repository.findByUsername(request.getUsername()).isPresent()) {
            return ResponseEntity.status(400)
                    .body(Map.of("message", "User already exists"));
        }

        Login user = new Login();
        user.setUsername(request.getUsername());
        user.setPassword(request.getPassword());

        repository.save(user);

        return ResponseEntity.ok(
                Map.of("message", "User registered successfully")
        );
    }

    //  PROTECTED API
    @GetMapping("/hello")
    public String hello() {
        return "Hello Authenticated User";
    }
}