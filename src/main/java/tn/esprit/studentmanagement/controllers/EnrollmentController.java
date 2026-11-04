package tn.esprit.studentmanagement.controllers;

import jakarta.validation.Valid;
import lombok.AllArgsConstructor;
import org.springframework.web.bind.annotation.*;
import tn.esprit.studentmanagement.dto.EnrollmentRequest;
import tn.esprit.studentmanagement.entities.Course;
import tn.esprit.studentmanagement.entities.Enrollment;
import tn.esprit.studentmanagement.entities.Student;
import tn.esprit.studentmanagement.services.IEnrollment;

import java.util.List;

@RestController
@RequestMapping("/Enrollment")
@CrossOrigin(origins = "http://localhost:4200")
@AllArgsConstructor
public class EnrollmentController {

    private final IEnrollment enrollmentService;

    @GetMapping("/getAllEnrollment")
    public List<Enrollment> getAllEnrollment() { return enrollmentService.getAllEnrollments(); }

    @GetMapping("/getEnrollment/{id}")
    public Enrollment getEnrollment(@PathVariable Long id) { return enrollmentService.getEnrollmentById(id); }

    @PostMapping("/createEnrollment")
    public Enrollment createEnrollment(@Valid @RequestBody EnrollmentRequest request) {
        Enrollment enrollment = new Enrollment();
        apply(enrollment, request);
        return enrollmentService.saveEnrollment(enrollment);
    }

    @PutMapping("/updateEnrollment/{id}")
    public Enrollment updateEnrollment(@PathVariable Long id, @Valid @RequestBody EnrollmentRequest request) {
        Enrollment enrollment = enrollmentService.getEnrollmentById(id);
        apply(enrollment, request);
        return enrollmentService.saveEnrollment(enrollment);
    }

    @DeleteMapping("/deleteEnrollment/{id}")
    public void deleteEnrollment(@PathVariable Long id) { enrollmentService.deleteEnrollment(id); }

    private static void apply(Enrollment enrollment, EnrollmentRequest request) {
        enrollment.setEnrollmentDate(request.enrollmentDate());
        enrollment.setGrade(request.grade());
        enrollment.setStatus(request.status());
        Student student = new Student();
        student.setIdStudent(request.studentId());
        enrollment.setStudent(student);
        if (request.courseId() != null) {
            Course course = new Course();
            course.setIdCourse(request.courseId());
            enrollment.setCourse(course);
        } else {
            enrollment.setCourse(null);
        }
    }
}
