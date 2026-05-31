# Contributing to Reverse-RAG

We welcome contributions from the community! This document provides guidelines and instructions for contributing.

## Code of Conduct

- Be respectful and inclusive
- Focus on privacy and security best practices
- Provide constructive feedback

## Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork**:
   ```bash
   git clone https://github.com/PunithTiwari/reverse-rag.git
   cd reverse-rag
   ```
3. **Create a virtual environment**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```
4. **Install in development mode**:
   ```bash
   pip install -e ".[dev,full]"
   ```

## Development Workflow

### Before Making Changes

1. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Keep your fork updated**:
   ```bash
   git remote add upstream https://github.com/PunithTiwari/reverse-rag.git
   git fetch upstream
   git rebase upstream/main
   ```

### Making Changes

- **Code style**: Follow PEP 8, use `black` for formatting
- **Type hints**: Add type annotations to new functions
- **Tests**: Write tests for new features (pytest)
- **Documentation**: Update docstrings and README as needed
- **Commit messages**: Use descriptive, present-tense commit messages

### Running Tests Locally

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src --cov-report=html

# Run specific test
pytest tests/test_file.py::test_function -v
```

### Code Quality Checks

```bash
# Format code
black src tests

# Sort imports
isort src tests

# Type checking
mypy src

# Check formatting without changing
black --check src tests
```

## Submitting Changes

1. **Push to your fork**:
   ```bash
   git push origin feature/your-feature-name
   ```

2. **Open a Pull Request** on GitHub:
   - Use a clear, descriptive title
   - Reference any related issues
   - Provide a summary of changes
   - Ensure all tests pass

3. **Code Review**: Address feedback from maintainers

## Areas for Contribution

- **Documentation**: Improve guides, examples, tutorials
- **Testing**: Add tests for untested code paths
- **Performance**: Optimize slow operations
- **Security**: Report vulnerabilities privately through GitHub Security Advisories.
- **Features**: Implement new privacy/security mechanisms

## Pull Request Guidelines

- Keep PRs focused and reasonably sized
- Include tests for new functionality
- Update documentation accordingly
- Ensure CI/CD checks pass
- Be responsive to review feedback

## Questions?

- Open a GitHub Discussion
- Check existing issues and documentation
- Review architecture docs in `docs/`

Thank you for contributing to Reverse-RAG! 🙏
