//! Translated programs become raw wgpu pipelines.
//!
//! Bevy 0.20's `PipelineCache` only accepts WGSL, WESL or SPIR-V text and recomposes WGSL
//! through naga_oil, so pack programs bypass it: the validated naga modules from
//! `shaderpack` reach wgpu unchanged as `ShaderSource::Naga` (the `naga-ir` wgpu feature),
//! and layouts come straight from each program's [`ProgramReflection`]. Pipelines are
//! created on the load worker inside a [`RejectionScope`], so a pack the device rejects
//! fails its load instead of raising a device error.

use super::plan::{MAX_COLOR_BUFFERS, color_buffer_of};
use shaderpack::{
    BlendFactor as PackFactor, BlendMode, BlendRule, BufferFormat, ProgramGroup, ProgramReflection,
    SampleType, SamplerBinding, SamplerClass, ScalarType, StageKind, StageMask,
    TextureDimension as PackDimension, ValueType, VertexAttribute,
};
use std::borrow::Cow;
use wgpu::{
    BindGroupLayout, BindGroupLayoutDescriptor, BindGroupLayoutEntry, BindingType, BlendComponent,
    BlendFactor, BlendOperation, BlendState, BufferBindingType, ColorTargetState, ColorWrites,
    Device, Features, SamplerBindingType, ShaderStages, StorageTextureAccess, TextureFormat,
    TextureSampleType, TextureUsages, TextureViewDimension, VertexAttribute as WgpuAttribute,
    VertexBufferLayout, VertexFormat, VertexStepMode,
};

/// Format of the pack's screen, which `final` writes as Minecraft's 8-bit framebuffer.
pub(crate) const SCREEN_FORMAT: TextureFormat = TextureFormat::Rgba8Unorm;

/// The device a pack is built for.
#[derive(Clone)]
pub(crate) struct GpuContext {
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub adapter: wgpu::Adapter,
}

impl GpuContext {
    pub(crate) fn support(&self) -> FormatSupport {
        FormatSupport::for_device(self.device.features(), |format| {
            self.adapter.get_texture_format_features(format)
        })
    }

    /// Whether the adapter can use `format` with every usage in `usages`.
    pub(crate) fn supports(&self, format: TextureFormat, usages: TextureUsages) -> bool {
        effective_format_features(self.device.features(), format, |format| {
            self.adapter.get_texture_format_features(format)
        })
        .allowed_usages
        .contains(usages)
    }

    /// Whether the device has image atomics on `format` (`TEXTURE_ATOMIC`, `r32ui`/`r32i`).
    pub(crate) fn supports_atomics(&self, format: TextureFormat) -> bool {
        self.device
            .features()
            .contains(wgpu::Features::TEXTURE_ATOMIC)
            && self.supports(format, TextureUsages::STORAGE_ATOMIC)
    }
}

/// Uses adapter-specific usages only when the device enabled them.
fn effective_format_features(
    features: Features,
    format: TextureFormat,
    adapter: impl Fn(TextureFormat) -> wgpu::TextureFormatFeatures,
) -> wgpu::TextureFormatFeatures {
    let mut support = if features.contains(Features::TEXTURE_ADAPTER_SPECIFIC_FORMAT_FEATURES) {
        adapter(format)
    } else {
        format.guaranteed_format_features(features)
    };
    if !features.contains(format.required_features()) {
        support.allowed_usages = TextureUsages::empty();
    }
    support
}

/// Device features that decide which pack buffer formats need a fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FormatSupport {
    /// `FLOAT32_FILTERABLE`: 32-bit float textures can use filtering samplers.
    pub float32_filterable: bool,
    /// `RG11B10UFLOAT_RENDERABLE`.
    pub rg11b10_renderable: bool,
    /// Exact 16-bit unorm buffers support render attachments; otherwise they use 32-bit
    /// floating-point formats.
    pub norm16: bool,
}

impl FormatSupport {
    /// Uses only the format usages guaranteed by the enabled device features.
    #[cfg(test)]
    pub(crate) fn from_features(features: Features) -> Self {
        Self::for_device(features, |format| {
            format.guaranteed_format_features(features)
        })
    }

    /// Enables exact norm16 targets only when every selected norm16 format can be attached.
    fn for_device(
        features: Features,
        adapter: impl Fn(TextureFormat) -> wgpu::TextureFormatFeatures,
    ) -> Self {
        let mut support = Self {
            float32_filterable: features.contains(Features::FLOAT32_FILTERABLE),
            rg11b10_renderable: features.contains(Features::RG11B10UFLOAT_RENDERABLE),
            norm16: features.contains(Features::TEXTURE_FORMAT_16BIT_NORM),
        };
        support.norm16 = support.norm16
            && BufferFormat::ALL
                .iter()
                .map(|format| texture_format(*format, support))
                .filter(|format| {
                    format
                        .required_features()
                        .contains(Features::TEXTURE_FORMAT_16BIT_NORM)
                })
                .all(|format| {
                    effective_format_features(features, format, &adapter)
                        .allowed_usages
                        .contains(TextureUsages::RENDER_ATTACHMENT | TextureUsages::TEXTURE_BINDING)
                });
        support
    }

    fn float32(self, format: TextureFormat, half: TextureFormat) -> TextureFormat {
        if self.float32_filterable {
            format
        } else {
            half
        }
    }
}

/// The renderable, sampleable wgpu format holding a pack buffer format. RGB formats gain
/// an alpha channel; formats wgpu cannot render (snorm, shared exponent, packed 16-bit)
/// widen to a float format with at least their range and precision. Declared 32-bit float
/// formats retain their storage-image format even when sampling cannot filter them.
pub(crate) fn texture_format(format: BufferFormat, support: FormatSupport) -> TextureFormat {
    use BufferFormat as B;
    use TextureFormat as T;
    let unorm16 = |exact: T, float: T, half: T| {
        if support.norm16 {
            exact
        } else {
            support.float32(float, half)
        }
    };
    match format {
        B::Rgba | B::Rgb8 | B::Rgba8 | B::Rgba2 | B::Rgba4 | B::R3G3B2 | B::Rgb5A1 | B::Rgb565 => {
            T::Rgba8Unorm
        }
        B::R8 => T::R8Unorm,
        B::Rg8 => T::Rg8Unorm,
        B::R8Snorm | B::R16f => T::R16Float,
        B::Rg8Snorm | B::Rg16f => T::Rg16Float,
        B::Rgb8Snorm | B::Rgba8Snorm | B::Rgb16f | B::Rgba16f | B::Rgb9E5 => T::Rgba16Float,
        B::R16 => unorm16(T::R16Unorm, T::R32Float, T::R16Float),
        B::Rg16 => unorm16(T::Rg16Unorm, T::Rg32Float, T::Rg16Float),
        B::Rgb16 | B::Rgba16 => unorm16(T::Rgba16Unorm, T::Rgba32Float, T::Rgba16Float),
        B::R16Snorm => support.float32(T::R32Float, T::R16Float),
        B::Rg16Snorm => support.float32(T::Rg32Float, T::Rg16Float),
        B::Rgb16Snorm | B::Rgba16Snorm => support.float32(T::Rgba32Float, T::Rgba16Float),
        B::R32f => T::R32Float,
        B::Rg32f => T::Rg32Float,
        B::Rgb32f | B::Rgba32f => T::Rgba32Float,
        B::R8i => T::R8Sint,
        B::Rg8i => T::Rg8Sint,
        B::Rgb8i | B::Rgba8i => T::Rgba8Sint,
        B::R8ui => T::R8Uint,
        B::Rg8ui => T::Rg8Uint,
        B::Rgb8ui | B::Rgba8ui => T::Rgba8Uint,
        B::R16i => T::R16Sint,
        B::Rg16i => T::Rg16Sint,
        B::Rgb16i | B::Rgba16i => T::Rgba16Sint,
        B::R16ui => T::R16Uint,
        B::Rg16ui => T::Rg16Uint,
        B::Rgb16ui | B::Rgba16ui => T::Rgba16Uint,
        B::R32i => T::R32Sint,
        B::Rg32i => T::Rg32Sint,
        B::Rgb32i | B::Rgba32i => T::Rgba32Sint,
        B::R32ui => T::R32Uint,
        B::Rg32ui => T::Rg32Uint,
        B::Rgb32ui | B::Rgba32ui => T::Rgba32Uint,
        B::Rgb10A2 => T::Rgb10a2Unorm,
        B::Rgb10A2ui => T::Rgb10a2Uint,
        B::R11fG11fB10f if support.rg11b10_renderable => T::Rg11b10Ufloat,
        B::R11fG11fB10f => T::Rgba16Float,
    }
}

/// Component kind a shader reads from or writes to a texture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Float,
    Sint,
    Uint,
}

/// The kind of a colour format.
pub(crate) fn format_kind(format: TextureFormat) -> Kind {
    match format.sample_type(None, None) {
        Some(TextureSampleType::Sint) => Kind::Sint,
        Some(TextureSampleType::Uint) => Kind::Uint,
        _ => Kind::Float,
    }
}

/// The kind of a reflected scalar type.
pub(crate) fn scalar_kind(ty: ValueType) -> Kind {
    match scalar_type(ty) {
        ScalarType::Int8
        | ScalarType::Int16
        | ScalarType::Int
        | ScalarType::Int64
        | ScalarType::Bool => Kind::Sint,
        ScalarType::Uint8 | ScalarType::Uint16 | ScalarType::Uint | ScalarType::Uint64 => {
            Kind::Uint
        }
        ScalarType::Half | ScalarType::Float | ScalarType::Double => Kind::Float,
    }
}

/// Returns the component type shared by a scalar, vector or matrix.
fn scalar_type(ty: ValueType) -> ScalarType {
    match ty {
        ValueType::Scalar(s) | ValueType::Vector { scalar: s, .. } => s,
        ValueType::Matrix { scalar, .. } => scalar,
    }
}

/// The kind a sampled texture declaration expects.
pub(crate) fn sample_kind(sample: SampleType) -> Option<Kind> {
    match sample {
        SampleType::Float => Some(Kind::Float),
        SampleType::Sint => Some(Kind::Sint),
        SampleType::Uint => Some(Kind::Uint),
        SampleType::Depth => None,
    }
}

/// Rejects texture shapes that wgpu cannot bind.
fn view_dimension(dimension: PackDimension) -> Result<TextureViewDimension, String> {
    Ok(match dimension {
        PackDimension::D1Array => return Err("1D array textures are unsupported by wgpu".into()),
        PackDimension::D1 => TextureViewDimension::D1,
        PackDimension::D2 => TextureViewDimension::D2,
        PackDimension::D2Array => TextureViewDimension::D2Array,
        PackDimension::D3 => TextureViewDimension::D3,
        PackDimension::Cube => TextureViewDimension::Cube,
