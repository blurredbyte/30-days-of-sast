## 2024-07-09 - Missing form labels in conceptual SAST demo
**Learning:** Found that conceptual demo templates like the Spring SAST demo in `day18` omitted form accessibility (like `<label>` tags with `for` attributes) to focus strictly on the security vulnerability (SQLi). However, ensuring forms are accessible is critical even in demo code.
**Action:** Always add explicit `<label>` tags with `for` and `id` bindings to form inputs in demo templates so that users testing with screen readers can easily navigate and understand the demo fields.
