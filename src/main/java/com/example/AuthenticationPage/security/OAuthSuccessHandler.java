package com.example.AuthenticationPage.security;

import com.example.AuthenticationPage.entity.Login;
import com.example.AuthenticationPage.repository.LoginRepository;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Map;

@Component
public class OAuthSuccessHandler implements AuthenticationSuccessHandler {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final LoginRepository repository;

    public OAuthSuccessHandler(LoginRepository repository) {
        this.repository = repository;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication)
            throws IOException, ServletException {

        OAuth2User user = (OAuth2User) authentication.getPrincipal();

        String email = user.getAttribute("email");
        String name = user.getAttribute("name");

        if (email == null) {
            email = user.getAttribute("sub");
        }

        // 🔥 CHECK IF USER EXISTS
        Login existingUser = repository.findByUsername(email).orElse(null);

        if (existingUser == null) {
            // ✅ CREATE NEW USER
            Login newUser = new Login();
            newUser.setUsername(email);
            newUser.setPassword(null); // OAuth user
            newUser.setProvider("GOOGLE");

            repository.save(newUser);

            System.out.println("✅ New OAuth user saved: " + email);
        } else {
            System.out.println("✅ Existing user logged in: " + email);
        }

        // 🔐 GENERATE JWT
        String token = JwtUtil.generateToken(email);

        response.setStatus(HttpStatus.OK.value());
        response.setContentType("application/json");

        objectMapper.writeValue(response.getWriter(),
                Map.of(
                        "token", token,
                        "email", email,
                        "name", name,
                        "message", "OAuth login successful",
                        "type", "Bearer"
                )
        );
    }
}
