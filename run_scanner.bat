@echo off
REM Simple batch file to run the Terraform Security Scanner on Windows

echo Starting Terraform Security Scanner...
python test_scanner.py

if %ERRORLEVEL% EQU 0 (
    echo.
    echo Scanner test completed successfully!
    echo.
    echo You can now run the scanner with:
    echo python main.py scan examples\vulnerable.tf --summary
    echo.
    echo Or generate a SARIF report:
    echo python main.py scan examples\vulnerable.tf --output report.sarif
) else (
    echo.
    echo Scanner test failed!
    echo Please check the error messages above.
)

pause
