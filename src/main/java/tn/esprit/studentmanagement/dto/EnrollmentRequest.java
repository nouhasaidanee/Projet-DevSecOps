package tn.esprit.studentmanagement.dto;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PastOrPresent;
import tn.esprit.studentmanagement.entities.Status;

import java.time.LocalDate;

/** [CORRIGE A2/A3] Seuls les champs autorises (pas d'idEnrollment), note entre 0 et 20. */
public record EnrollmentRequest(
        @NotNull @PastOrPresent LocalDate enrollmentDate,
        @DecimalMin("0.0") @DecimalMax("20.0") Double grade,
        @NotNull Status status,
        @NotNull Long studentId,
        Long courseId) {
}
