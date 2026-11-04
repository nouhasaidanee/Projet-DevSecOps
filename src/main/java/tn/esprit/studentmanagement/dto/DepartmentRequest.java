package tn.esprit.studentmanagement.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** [CORRIGE A2/A3] Seuls les champs autorises (pas d'idDepartment), tous valides. */
public record DepartmentRequest(
        @NotBlank @Size(max = 100) String name,
        @Size(max = 100) String location,
        @Pattern(regexp = "^\\+?[0-9 ]{8,15}$") String phone,
        @Size(max = 100) String head) {
}
