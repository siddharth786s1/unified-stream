//! Screen capture via DXGI Desktop Duplication with automatic GDI fallback.

use std::ffi::c_void;
use std::time::Instant;

use thiserror::Error;
use windows::core::{Interface, BOOL, HRESULT};
use windows::Win32::Foundation::{HMODULE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1,
    IDXGIOutputDuplication, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EnumDisplayMonitors, GetDC, GetDIBits, GetMonitorInfoW, ReleaseDC, SelectObject, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HDC, HMONITOR, MONITORINFO, SRCCOPY,
};

/// Errors produced by screen capture sources.
#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("DXGI desktop duplication access lost")]
    AccessLost,

    #[error("monitor index {0} not found")]
    MonitorNotFound(u32),

    #[error("capture unsupported: {0}")]
    Unsupported(String),

    #[error("windows API error: {0}")]
    Windows(#[from] windows::core::Error),

    #[error("GDI capture failed: {0}")]
    GdiFailed(String),
}

/// Backing storage for a captured video frame.
#[derive(Debug, Clone)]
pub enum FrameStorage {
    D3D11Texture(ID3D11Texture2D),
    CpuBgra(Vec<u8>),
}

/// A single captured frame with dimensions, monotonic timestamp, and pixel storage.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp_us: u64,
    pub storage: FrameStorage,
}

/// Common interface for screen capture backends.
pub trait CaptureSource {
    /// Attempts to acquire the next frame within `timeout_ms`.
    /// Returns `Ok(None)` when no new frame is available before the timeout.
    fn acquire_next_frame(
        &mut self,
        timeout_ms: u32,
    ) -> Result<Option<CapturedFrame>, CaptureError>;

    /// Re-initializes the capture session (e.g. after `CaptureError::AccessLost`).
    fn reset(&mut self) -> Result<(), CaptureError>;
}

/// Acquires the next frame, automatically calling `reset()` and retrying once on `AccessLost`.
pub fn acquire_with_recovery<C: CaptureSource>(
    source: &mut C,
    timeout_ms: u32,
) -> Result<Option<CapturedFrame>, CaptureError> {
    match source.acquire_next_frame(timeout_ms) {
        Err(CaptureError::AccessLost) => {
            source.reset()?;
            source.acquire_next_frame(timeout_ms)
        }
        other => other,
    }
}

/// DXGI Desktop Duplication capturer with automatic `GdiCapturer` fallback.
pub struct DxgiCapturer {
    monitor_index: u32,
    backend: Option<CapturerBackend>,
}

enum CapturerBackend {
    Dxgi(DxgiState),
    Gdi(GdiCapturer),
}

struct DxgiState {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    width: u32,
    height: u32,
    start_time: Instant,
}

impl DxgiCapturer {
    /// Creates a new capturer for `monitor_index`, falling back to `GdiCapturer` if DXGI
    /// Desktop Duplication is unavailable.
    pub fn new(monitor_index: u32) -> Result<Self, CaptureError> {
        let backend = Self::init_backend(monitor_index)?;
        Ok(Self {
            monitor_index,
            backend: Some(backend),
        })
    }

    fn init_backend(monitor_index: u32) -> Result<CapturerBackend, CaptureError> {
        match DxgiState::new(monitor_index) {
            Ok(state) => Ok(CapturerBackend::Dxgi(state)),
            Err(CaptureError::MonitorNotFound(idx)) => Err(CaptureError::MonitorNotFound(idx)),
            Err(_) => {
                let gdi = GdiCapturer::new(monitor_index)?;
                Ok(CapturerBackend::Gdi(gdi))
            }
        }
    }

    /// Returns `true` if using DXGI Desktop Duplication, `false` if using GDI fallback.
    pub fn is_dxgi(&self) -> bool {
        matches!(self.backend, Some(CapturerBackend::Dxgi(_)))
    }
}

impl CaptureSource for DxgiCapturer {
    fn acquire_next_frame(
        &mut self,
        timeout_ms: u32,
    ) -> Result<Option<CapturedFrame>, CaptureError> {
        match self.backend.as_mut() {
            Some(CapturerBackend::Dxgi(state)) => state.acquire_next_frame(timeout_ms),
            Some(CapturerBackend::Gdi(gdi)) => gdi.acquire_next_frame(timeout_ms),
            None => Err(CaptureError::Unsupported(
                "capturer backend not initialized".to_string(),
            )),
        }
    }

    fn reset(&mut self) -> Result<(), CaptureError> {
        match self.backend.as_mut() {
            Some(CapturerBackend::Gdi(gdi)) => gdi.reset(),
            _ => {
                // Drop existing DXGI duplication session before creating a new one.
                self.backend = None;
                self.backend = Some(Self::init_backend(self.monitor_index)?);
                Ok(())
            }
        }
    }
}

impl DxgiState {
    fn new(monitor_index: u32) -> Result<Self, CaptureError> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };
        let (adapter, output) = find_adapter_and_output(&factory, monitor_index)?;
        let desc = unsafe { output.GetDesc()? };
        let rect = desc.DesktopCoordinates;
        let width = (rect.right - rect.left).max(0) as u32;
        let height = (rect.bottom - rect.top).max(0) as u32;
        if width == 0 || height == 0 {
            return Err(CaptureError::Unsupported(
                "monitor reported zero dimensions".to_string(),
            ));
        }

        let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&feature_levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )?;
        }
        let device = device.ok_or_else(|| {
            CaptureError::Unsupported("D3D11CreateDevice returned null device".to_string())
        })?;
        let context = context.ok_or_else(|| {
            CaptureError::Unsupported("D3D11CreateDevice returned null context".to_string())
        })?;

        let output1: IDXGIOutput1 = output.cast()?;
        let duplication = unsafe { output1.DuplicateOutput(&device)? };

        Ok(Self {
            device,
            context,
            duplication,
            width,
            height,
            start_time: Instant::now(),
        })
    }

    fn acquire_next_frame(
        &mut self,
        timeout_ms: u32,
    ) -> Result<Option<CapturedFrame>, CaptureError> {
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut desktop_resource = None;
        let hr = unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut desktop_resource)
        };

        if let Err(err) = hr {
            let code: HRESULT = err.code();
            if code == DXGI_ERROR_WAIT_TIMEOUT {
                return Ok(None);
            }
            if code == DXGI_ERROR_ACCESS_LOST {
                return Err(CaptureError::AccessLost);
            }
            return Err(CaptureError::Windows(err));
        }

        // Ensure ReleaseFrame is always called once AcquireNextFrame succeeded.
        let result = (|| -> Result<CapturedFrame, CaptureError> {
            let resource = desktop_resource.ok_or_else(|| {
                CaptureError::Unsupported("AcquireNextFrame returned null resource".to_string())
            })?;
            let src_tex: ID3D11Texture2D = resource.cast()?;
            let mut src_desc = D3D11_TEXTURE2D_DESC::default();
            unsafe { src_tex.GetDesc(&mut src_desc) };

            let copy_desc = D3D11_TEXTURE2D_DESC {
                Width: src_desc.Width,
                Height: src_desc.Height,
                MipLevels: 1,
                ArraySize: 1,
                Format: src_desc.Format,
                SampleDesc: src_desc.SampleDesc,
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: 0,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };

            let mut dst_tex: Option<ID3D11Texture2D> = None;
            unsafe {
                self.device
                    .CreateTexture2D(&copy_desc, None, Some(&mut dst_tex))?;
            }
            let dst_tex = dst_tex.ok_or_else(|| {
                CaptureError::Unsupported("CreateTexture2D returned null".to_string())
            })?;
            unsafe {
                self.context.CopyResource(&dst_tex, &src_tex);
            }

            Ok(CapturedFrame {
                width: self.width,
                height: self.height,
                timestamp_us: self.start_time.elapsed().as_micros() as u64,
                storage: FrameStorage::D3D11Texture(dst_tex),
            })
        })();

        let _ = unsafe { self.duplication.ReleaseFrame() };
        result.map(Some)
    }
}

fn find_adapter_and_output(
    factory: &IDXGIFactory1,
    monitor_index: u32,
) -> Result<(IDXGIAdapter1, IDXGIOutput), CaptureError> {
    let mut current_idx = 0u32;
    let mut adapter_idx = 0u32;
    while let Ok(adapter) = unsafe { factory.EnumAdapters1(adapter_idx) } {
        let mut output_idx = 0u32;
        while let Ok(output) = unsafe { adapter.EnumOutputs(output_idx) } {
            if current_idx == monitor_index {
                return Ok((adapter, output));
            }
            current_idx += 1;
            output_idx += 1;
        }
        adapter_idx += 1;
    }
    Err(CaptureError::MonitorNotFound(monitor_index))
}

/// CPU-backed GDI `BitBlt` screen capturer used as a universal fallback.
pub struct GdiCapturer {
    monitor_index: u32,
    rect: RECT,
    start_time: Instant,
}

impl GdiCapturer {
    /// Creates a new GDI capturer targeting `monitor_index`.
    pub fn new(monitor_index: u32) -> Result<Self, CaptureError> {
        let rect = enumerate_monitor_rect(monitor_index)?;
        Ok(Self {
            monitor_index,
            rect,
            start_time: Instant::now(),
        })
    }
}

impl CaptureSource for GdiCapturer {
    fn acquire_next_frame(
        &mut self,
        _timeout_ms: u32,
    ) -> Result<Option<CapturedFrame>, CaptureError> {
        let width = (self.rect.right - self.rect.left).max(0) as u32;
        let height = (self.rect.bottom - self.rect.top).max(0) as u32;
        if width == 0 || height == 0 {
            return Err(CaptureError::GdiFailed(
                "monitor has zero dimensions".to_string(),
            ));
        }

        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                return Err(CaptureError::GdiFailed("GetDC(NULL) failed".to_string()));
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(None, screen_dc);
                return Err(CaptureError::GdiFailed(
                    "CreateCompatibleDC failed".to_string(),
                ));
            }
            let bitmap = CreateCompatibleBitmap(screen_dc, width as i32, height as i32);
            if bitmap.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(CaptureError::GdiFailed(
                    "CreateCompatibleBitmap failed".to_string(),
                ));
            }

            let byte_len = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or_else(|| CaptureError::GdiFailed("frame dimensions overflow".to_string()))?;

            let old_obj = SelectObject(mem_dc, bitmap.into());
            let blt_ok = BitBlt(
                mem_dc,
                0,
                0,
                width as i32,
                height as i32,
                Some(screen_dc),
                self.rect.left,
                self.rect.top,
                SRCCOPY | CAPTUREBLT,
            );
            // Restore original bitmap into mem_dc before calling GetDIBits.
            SelectObject(mem_dc, old_obj);

            let mut buf = vec![0u8; byte_len];
            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = width as i32;
            // Negative height requests top-down BGRA layout.
            bmi.bmiHeader.biHeight = -(height as i32);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB.0;

            let lines = if blt_ok.is_ok() {
                GetDIBits(
                    mem_dc,
                    bitmap,
                    0,
                    height,
                    Some(buf.as_mut_ptr() as *mut c_void),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(None, screen_dc);

            if blt_ok.is_err() || lines == 0 {
                return Err(CaptureError::GdiFailed(
                    "BitBlt/GetDIBits failed".to_string(),
                ));
            }

            Ok(Some(CapturedFrame {
                width,
                height,
                timestamp_us: self.start_time.elapsed().as_micros() as u64,
                storage: FrameStorage::CpuBgra(buf),
            }))
        }
    }

    fn reset(&mut self) -> Result<(), CaptureError> {
        self.rect = enumerate_monitor_rect(self.monitor_index)?;
        Ok(())
    }
}

unsafe extern "system" fn enum_monitor_proc(
    hmonitor: HMONITOR,
    _hdc: HDC,
    _lprect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let monitors = &mut *(lparam.0 as *mut Vec<RECT>);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if GetMonitorInfoW(hmonitor, &mut info).as_bool() {
        monitors.push(info.rcMonitor);
    }
    BOOL(1)
}

fn enumerate_monitor_rect(monitor_index: u32) -> Result<RECT, CaptureError> {
    let mut rects: Vec<RECT> = Vec::new();
    let lparam = LPARAM(&mut rects as *mut Vec<RECT> as isize);
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(enum_monitor_proc), lparam) };
    rects
        .get(monitor_index as usize)
        .copied()
        .ok_or(CaptureError::MonitorNotFound(monitor_index))
}
