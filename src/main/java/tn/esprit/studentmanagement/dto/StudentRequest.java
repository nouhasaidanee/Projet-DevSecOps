package tn.esprit.studentmanagement.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Past;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;

/** [CORRIGE A2/A3] Seuls les champs autorises (pas d'idStudent), tous valides. */
public record StudentRequest(
        @NotBlank @Size(max = 50) String firstName,
        @NotBlank @Size(max = 50) String lastName,
        @NotBlank @Email @Size(max = 100) String email,
        @Pattern(regexp = "^\\+?[0-9 ]{8,15}$") String phone,
        @Past LocalDate dateOfBirth,
        @Size(max = 255) String address) {
}
