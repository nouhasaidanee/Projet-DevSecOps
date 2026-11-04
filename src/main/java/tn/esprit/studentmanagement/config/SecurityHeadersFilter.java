package tn.esprit.studentmanagement.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * [CORRIGE - DAST ZAP / OWASP A02:2025] En-tetes HTTP de securite ajoutes a CHAQUE reponse.
 * Ces protections sont appliquees par le navigateur : elles completent les corrections du code.
 */
@Component
public class SecurityHeadersFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        // API JSON : aucun contenu externe autorise, pas d'affichage dans une iframe
        response.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        // Le navigateur ne "devine" pas le type de contenu
        response.setHeader("X-Content-Type-Options", "nosniff");
        // Protection contre le clickjacking (navigateurs anciens)
        response.setHeader("X-Frame-Options", "DENY");
        // Aucune URL transmise aux autres sites
        response.setHeader("Referrer-Policy", "no-referrer");
        // Aucun acces camera / micro / geolocalisation
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        // Nos ressources ne peuvent pas etre chargees par d'autres sites
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        // Donnees d'etudiants : jamais mises en cache
        response.setHeader("Cache-Control", "no-store");
        chain.doFilter(request, response);
    }
}
