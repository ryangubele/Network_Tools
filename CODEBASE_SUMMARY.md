# Network Tools - Codebase Summary

## What's Being Committed to Main Repository

### Core PowerShell Module
- **Network-Tools.psd1** - PowerShell module manifest with dependencies and configuration
- **Network-Tools.psm1** - Main PowerShell module code containing the Invoke-SubnetCalculator function
- **Network-Tools.ps1** - Entry point script
- **Network-Tools.Format.ps1xml** - Custom formatting definitions

### Web UI (Browser-based Interface)
- **web/app.js** - Frontend application logic (vanilla JavaScript, no frameworks)
- **web/app.css** - Styling for the web interface
- **web/tools.json** - Configuration and tool definitions
- **web/index.html** (if present) - HTML template

### Documentation
- **README.md** - Main project documentation
- **docs/tools/invoke-subnetcalculator.md** - Official cmdlet documentation

### Testing & Development
- **test-subnet.ps1** - Example test script for users/developers
- **tests/** - Test suite directory with Pester tests
- **.gitignore** - Git ignore configuration

### Scripts
- **scripts/** - Helper scripts directory

### Data
- **data/** - Data files directory

## What's NOT Being Committed (Excluded in .gitignore)

### Temporary Development Documentation
These are testing, debugging, and development-only files that should not be shipped:
- BROWSER_TESTING_QUICK_START.md
- CURRENT_BUILD_STATUS.md
- DEPENDENCY_VERIFICATION_REPORT.md
- FINAL_VERIFICATION_REPORT.md
- FIXES_SUMMARY.md
- PRODUCTION_DEPLOYMENT_SUMMARY.md
- PRODUCTION_READINESS.md
- SUBNET_CALCULATOR_IMPLEMENTATION.md
- TESTING_COMPLETE.md
- TEST_RESULTS.md
- WEB_UI_FIXED_SUMMARY.md
- WEB_UI_PREVIEW.html
- WEB_UI_SCREENSHOT_GUIDE.md
- WEB_UI_SETUP.md
- WEB_UI_TESTING_GUIDE.md
- testResults.xml

### Local Dependencies
- **node_modules/** - Node.js dependencies (development-only, generated)
- **/tests/web/node_modules/** - Test-specific Node.js dependencies

### Local Secrets & Configuration
- publish-local.ps1
- scripts/publish-local.ps1
- AGENTS.md

## Dependency Management

### PowerShell Module Dependencies
The module uses only built-in PowerShell features. No external packages are required.

Required PowerShell version: **5.1 or higher** (specified in Network-Tools.psd1)

### Web UI Dependencies
The web UI uses **only vanilla HTML, CSS, and JavaScript**:
- No frameworks (React, Vue, Angular, etc.)
- No build tools required
- No npm packages ship with the module
- Runs entirely in the browser with no server-side dependencies

### Development-Only Dependencies
If you're developing and want to run tests:
- Node.js (for running test harness in `tests/web/`)
- Required npm packages listed in `tests/web/package.json` (not shipped to production)

## Production Readiness

✅ **What's shipped:**
- Subnet calculator function
- Web UI for browser-based subnet calculations
- Full CLI support in PowerShell terminal
- Comprehensive documentation

✅ **What's NOT shipped:**
- Development tools and test harnesses
- Temporary documentation
- Node.js or any npm dependencies
- Testing infrastructure

## Usage

### Terminal (PowerShell)
```powershell
Invoke-SubnetCalculator -IPAddress 97.186.114.110 -SubnetMask 255.255.255.252
```

### Web UI
1. Run: `Start-SubnetCalculatorWeb`
2. Opens browser-based calculator
3. No server installation required

## File Structure
```
Network-Tools/
├── Network-Tools.psd1          ✅ COMMITTED
├── Network-Tools.psm1          ✅ COMMITTED
├── Network-Tools.ps1           ✅ COMMITTED
├── Network-Tools.Format.ps1xml ✅ COMMITTED
├── README.md                   ✅ COMMITTED
├── test-subnet.ps1             ✅ COMMITTED
├── web/
│   ├── app.js                  ✅ COMMITTED
│   ├── app.css                 ✅ COMMITTED
│   └── tools.json              ✅ COMMITTED
├── docs/
│   └── tools/
│       └── invoke-subnetcalculator.md  ✅ COMMITTED
├── tests/
│   └── web/
│       └── node_modules/       ❌ IGNORED (development only)
├── scripts/                    ✅ COMMITTED
├── data/                       ✅ COMMITTED
├── .gitignore                  ✅ COMMITTED
└── [Temporary docs]            ❌ IGNORED (see .gitignore)
```

## Important Notes

- **No Node.js** is included in production
- **No external dependencies** beyond built-in PowerShell
- **Web UI is self-contained** (pure JavaScript/CSS/HTML)
- **All development tools** are excluded from commits
- **Documentation is production-ready** (official docs in /docs folder)
