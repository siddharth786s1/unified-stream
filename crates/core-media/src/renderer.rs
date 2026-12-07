//! Direct3D 11 swapchain presenter for low-latency BGRA/texture rendering.

use std::ffi::c_void;

use windows::core::Interface;
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIFactory2, IDXGISwapChain1, DXGI_PRESENT, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_EFFECT_FLIP_DISCARD,
    DXGI_USAGE_RENDER_TARGET_OUTPUT,
};

use crate::{bgra_byte_len, MediaError, MAX_VIDEO_DIMENSION};

/// Presents decoded BGRA buffers or D3D11 textures to a Win32 `HWND` via a DXGI flip-discard swapchain.
pub struct D3d11Presenter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    swap_chain: IDXGISwapChain1,
    backbuffer: Option<ID3D11Texture2D>,
    width: u32,
    height: u32,
}

impl D3d11Presenter {
    /// Creates a D3D11 swapchain presenter bound to `hwnd` with initial dimensions `width x height`.
    pub fn new(hwnd: isize, width: u32, height: u32) -> Result<Self, MediaError> {
        if hwnd == 0 {
            return Err(MediaError::InvalidWindowHandle);
        }
        let _ = bgra_byte_len(width, height)?;

        let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&feature_levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| MediaError::D3d11(e.to_string()))?;
        }
        let device = device.ok_or_else(|| {
            MediaError::D3d11("D3D11CreateDevice returned null device".to_string())
        })?;
        let context = context.ok_or_else(|| {
            MediaError::D3d11("D3D11CreateDevice returned null context".to_string())
        })?;

        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| MediaError::D3d11(e.to_string()))?;
        let adapter: IDXGIAdapter = unsafe {
            dxgi_device
                .GetAdapter()
                .map_err(|e| MediaError::D3d11(e.to_string()))?
        };
        let factory: IDXGIFactory2 = unsafe {
            adapter
                .GetParent()
                .map_err(|e| MediaError::D3d11(e.to_string()))?
        };

        let desc = DXGI_SWAP_CHAIN_DESC1 {
            Width: width,
            Height: height,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            Stereo: false.into(),
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            Scaling: DXGI_SCALING_STRETCH,
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
            Flags: 0,
        };

        let hwnd = HWND(hwnd as *mut c_void);
        let swap_chain = unsafe {
            factory
                .CreateSwapChainForHwnd(&device, hwnd, &desc, None, None)
                .map_err(|e| MediaError::D3d11(e.to_string()))?
        };

        let backbuffer: ID3D11Texture2D = unsafe {
            swap_chain
                .GetBuffer(0)
                .map_err(|e| MediaError::D3d11(e.to_string()))?
        };

        Ok(Self {
            device,
            context,
            swap_chain,
            backbuffer: Some(backbuffer),
            width,
            height,
        })
    }

    /// Returns a reference to the presenter's `ID3D11Device` for callers sharing GPU textures.
    pub fn device(&self) -> &ID3D11Device {
        &self.device
    }

    /// Uploads a tightly packed BGRA frame and presents it immediately.
    pub fn present_bgra(&mut self, width: u32, height: u32, bgra: &[u8]) -> Result<(), MediaError> {
        let expected = bgra_byte_len(width, height)?;
        if bgra.len() < expected {
            return Err(MediaError::InvalidPixelBuffer(format!(
                "expected at least {expected} BGRA bytes, got {}",
                bgra.len()
            )));
        }

        if width != self.width || height != self.height {
            self.resize(width, height)?;
        }

        let backbuffer = self
            .backbuffer
            .as_ref()
            .ok_or_else(|| MediaError::D3d11("missing swapchain backbuffer".to_string()))?;

        unsafe {
            self.context.UpdateSubresource(
                backbuffer,
                0,
                None,
                bgra.as_ptr() as *const c_void,
                width * 4,
                0,
            );
            self.swap_chain
                .Present(0, DXGI_PRESENT(0))
                .ok()
                .map_err(|e| MediaError::D3d11(e.to_string()))?;
        }
        Ok(())
    }

    /// Copies a GPU D3D11 texture (owned by `self.device()`) to the backbuffer and presents it.
    pub fn present_texture(&mut self, texture: &ID3D11Texture2D) -> Result<(), MediaError> {
        let tex_device = unsafe {
            texture
                .GetDevice()
                .map_err(|e| MediaError::D3d11(e.to_string()))?
        };
        if tex_device.as_raw() != self.device.as_raw() {
            return Err(MediaError::D3d11(
                "texture belongs to a different D3D11 device".to_string(),
            ));
        }

        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(MediaError::D3d11(format!(
                "unsupported texture format {:?}; expected DXGI_FORMAT_B8G8R8A8_UNORM",
                desc.Format
            )));
        }
        if desc.Width == 0
            || desc.Height == 0
            || desc.Width > MAX_VIDEO_DIMENSION
            || desc.Height > MAX_VIDEO_DIMENSION
        {
            return Err(MediaError::InvalidDimensions {
                width: desc.Width,
                height: desc.Height,
            });
        }

        if desc.Width != self.width || desc.Height != self.height {
            self.resize(desc.Width, desc.Height)?;
        }

        let backbuffer = self
            .backbuffer
            .as_ref()
            .ok_or_else(|| MediaError::D3d11("missing swapchain backbuffer".to_string()))?;

        unsafe {
            self.context.CopyResource(backbuffer, texture);
            self.swap_chain
                .Present(0, DXGI_PRESENT(0))
                .ok()
                .map_err(|e| MediaError::D3d11(e.to_string()))?;
        }
        Ok(())
    }

    fn resize(&mut self, width: u32, height: u32) -> Result<(), MediaError> {
        let _ = bgra_byte_len(width, height)?;
        unsafe {
            // Release the backbuffer COM reference before calling ResizeBuffers.
            self.backbuffer = None;
            self.swap_chain
                .ResizeBuffers(
                    2,
                    width,
                    height,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                    DXGI_SWAP_CHAIN_FLAG(0),
                )
                .map_err(|e| MediaError::D3d11(e.to_string()))?;
            self.backbuffer = Some(
                self.swap_chain
                    .GetBuffer(0)
                    .map_err(|e| MediaError::D3d11(e.to_string()))?,
            );
        }
        self.width = width;
        self.height = height;
        Ok(())
    }
}
