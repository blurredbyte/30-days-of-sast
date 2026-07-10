## 2024-07-10 - Forms lack label elements
**Learning:** Forms in the Spring Boot demo templates were using raw text preceding input fields instead of semantic `<label>` elements, making them inaccessible to screen readers.
**Action:** Always wrap form input labels in `<label>` tags with `for` attributes matching the input's `id` to ensure screen reader accessibility.