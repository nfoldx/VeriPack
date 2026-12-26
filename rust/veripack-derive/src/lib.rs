//! Procedural derive macro for `VeriPack` (`veripack.schema.v1`).
//!
//! Generates deterministic canonical encoding, strict 1:1 decoding, and
//! 32-byte chunked SHA-256 `hash_tree_root` for structs and tagged enums.
//! Compile-time rejects `f32` and `f64` fields.

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Data, DeriveInput, Fields, Type};

fn contains_forbidden_float(ty: &Type) -> Option<&'static str> {
    match ty {
        Type::Path(tp) => {
            if let Some(seg) = tp.path.segments.last() {
                let ident = seg.ident.to_string();
                if ident == "f32" {
                    return Some("f32");
                }
                if ident == "f64" {
                    return Some("f64");
                }
                if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
                    for arg in &args.args {
                        if let syn::GenericArgument::Type(inner) = arg {
                            if let Some(found) = contains_forbidden_float(inner) {
                                return Some(found);
                            }
                        }
                    }
                }
            }
            None
        }
        Type::Array(arr) => contains_forbidden_float(&arr.elem),
        Type::Slice(sl) => contains_forbidden_float(&sl.elem),
        Type::Tuple(tup) => {
            for elem in &tup.elems {
                if let Some(found) = contains_forbidden_float(elem) {
                    return Some(found);
                }
            }
            None
        }
        Type::Reference(r) => contains_forbidden_float(&r.elem),
        _ => None,
    }
}

#[proc_macro_derive(VeriPack)]
pub fn derive_veripack(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let name = &input.ident;
    let generics = &input.generics;
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let expanded = match &input.data {
        Data::Struct(data_struct) => match &data_struct.fields {
            Fields::Named(fields) => {
                let mut encode_stmts = Vec::new();
                let mut decode_stmts = Vec::new();
                let mut chunk_stmts = Vec::new();
                let mut field_names = Vec::new();

                for f in &fields.named {
                    if let Some(bad) = contains_forbidden_float(&f.ty) {
                        let msg = format!(
                            "VeriPack forbids floating-point type `{bad}` in field `{}`; use an exact integer type (`u64`/`u128`/`i128`), `veripack::Bps`, `veripack::UFixed<SCALE>`, or `veripack::FixedDecimal<SCALE>` instead",
                            f.ident.as_ref().unwrap()
                        );
                        return syn::Error::new_spanned(&f.ty, msg)
                            .to_compile_error()
                            .into();
                    }
                    let ident = f.ident.as_ref().unwrap();
                    let ty = &f.ty;
                    field_names.push(ident);
                    encode_stmts.push(quote! {
                        ::veripack::VeriPack::encode(&self.#ident, buf);
                    });
                    decode_stmts.push(quote! {
                        let #ident = <#ty as ::veripack::VeriPack>::decode(reader)?;
                    });
                    chunk_stmts.push(quote! {
                        ::veripack::VeriPack::hash_tree_root(&self.#ident)
                    });
                }

                quote! {
                    impl #impl_generics ::veripack::VeriPack for #name #ty_generics #where_clause {
                        fn encode(&self, buf: &mut ::veripack::alloc::vec::Vec<u8>) {
                            #(#encode_stmts)*
                        }

                        fn decode(reader: &mut ::veripack::Reader<'_>) -> ::core::result::Result<Self, ::veripack::VeriPackError> {
                            #(#decode_stmts)*
                            ::core::result::Result::Ok(Self {
                                #(#field_names),*
                            })
                        }

                        fn hash_tree_root(&self) -> ::veripack::Chunk {
                            let chunks: ::veripack::alloc::vec::Vec<::veripack::Chunk> = ::veripack::alloc::vec![
                                #(#chunk_stmts),*
                            ];
                            ::veripack::merkleize_chunks(&chunks)
                        }
                    }
                }
            }
            Fields::Unnamed(fields) => {
                let mut encode_stmts = Vec::new();
                let mut decode_exprs = Vec::new();
                let mut chunk_stmts = Vec::new();

                for (idx, f) in fields.unnamed.iter().enumerate() {
                    if let Some(bad) = contains_forbidden_float(&f.ty) {
                        let msg = format!(
                            "VeriPack forbids floating-point type `{bad}`; use an exact integer type (`u64`/`u128`/`i128`), `veripack::Bps`, `veripack::UFixed<SCALE>`, or `veripack::FixedDecimal<SCALE>` instead"
                        );
                        return syn::Error::new_spanned(&f.ty, msg)
                            .to_compile_error()
                            .into();
                    }
                    let index = syn::Index::from(idx);
                    let ty = &f.ty;
                    encode_stmts.push(quote! {
                        ::veripack::VeriPack::encode(&self.#index, buf);
                    });
                    decode_exprs.push(quote! {
                        <#ty as ::veripack::VeriPack>::decode(reader)?
                    });
                    chunk_stmts.push(quote! {
                        ::veripack::VeriPack::hash_tree_root(&self.#index)
                    });
                }

                quote! {
                    impl #impl_generics ::veripack::VeriPack for #name #ty_generics #where_clause {
                        fn encode(&self, buf: &mut ::veripack::alloc::vec::Vec<u8>) {
                            #(#encode_stmts)*
                        }

                        fn decode(reader: &mut ::veripack::Reader<'_>) -> ::core::result::Result<Self, ::veripack::VeriPackError> {
                            ::core::result::Result::Ok(Self(#(#decode_exprs),*))
                        }

                        fn hash_tree_root(&self) -> ::veripack::Chunk {
                            let chunks: ::veripack::alloc::vec::Vec<::veripack::Chunk> = ::veripack::alloc::vec![
                                #(#chunk_stmts),*
                            ];
                            ::veripack::merkleize_chunks(&chunks)
                        }
                    }
                }
            }
            Fields::Unit => {
                quote! {
                    impl #impl_generics ::veripack::VeriPack for #name #ty_generics #where_clause {
                        fn encode(&self, _buf: &mut ::veripack::alloc::vec::Vec<u8>) {}
                        fn decode(_reader: &mut ::veripack::Reader<'_>) -> ::core::result::Result<Self, ::veripack::VeriPackError> {
                            ::core::result::Result::Ok(Self)
                        }
                        fn hash_tree_root(&self) -> ::veripack::Chunk {
                            [0u8; 32]
                        }
                    }
                }
            }
        },
        Data::Enum(data_enum) => {
            if data_enum.variants.len() > 255 {
                return syn::Error::new_spanned(
                    name,
                    "VeriPack tagged unions support at most 255 variants",
                )
                .to_compile_error()
                .into();
            }
            let mut encode_arms = Vec::new();
            let mut decode_arms = Vec::new();
            let mut root_arms = Vec::new();

            for (idx, variant) in data_enum.variants.iter().enumerate() {
                let tag = idx as u8;
                let v_ident = &variant.ident;
                match &variant.fields {
                    Fields::Unit => {
                        encode_arms.push(quote! {
                            Self::#v_ident => {
                                buf.push(#tag);
                            }
                        });
                        decode_arms.push(quote! {
                            #tag => ::core::result::Result::Ok(Self::#v_ident),
                        });
                        root_arms.push(quote! {
                            Self::#v_ident => ::veripack::hash_tagged_union([0u8; 32], #tag),
                        });
                    }
                    Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                        let f = fields.unnamed.first().unwrap();
                        if let Some(bad) = contains_forbidden_float(&f.ty) {
                            let msg = format!(
                                "VeriPack forbids floating-point type `{bad}` in variant `{v_ident}`; use an exact integer type (`u64`/`u128`/`i128`), `veripack::Bps`, `veripack::UFixed<SCALE>`, or `veripack::FixedDecimal<SCALE>` instead"
                            );
                            return syn::Error::new_spanned(&f.ty, msg)
                                .to_compile_error()
                                .into();
                        }
                        let ty = &f.ty;
                        encode_arms.push(quote! {
                            Self::#v_ident(v) => {
                                buf.push(#tag);
                                ::veripack::VeriPack::encode(v, buf);
                            }
                        });
                        decode_arms.push(quote! {
                            #tag => {
                                let v = <#ty as ::veripack::VeriPack>::decode(reader)?;
                                ::core::result::Result::Ok(Self::#v_ident(v))
                            }
                        });
                        root_arms.push(quote! {
                            Self::#v_ident(v) => {
                                ::veripack::hash_tagged_union(::veripack::VeriPack::hash_tree_root(v), #tag)
                            }
                        });
                    }
                    _ => {
                        return syn::Error::new_spanned(
                            variant,
                            "VeriPack enum derive supports unit variants and single-tuple variants",
                        )
                        .to_compile_error()
                        .into();
                    }
                }
            }

            quote! {
                impl #impl_generics ::veripack::VeriPack for #name #ty_generics #where_clause {
                    fn encode(&self, buf: &mut ::veripack::alloc::vec::Vec<u8>) {
                        match self {
                            #(#encode_arms)*
                        }
                    }

                    fn decode(reader: &mut ::veripack::Reader<'_>) -> ::core::result::Result<Self, ::veripack::VeriPackError> {
                        let tag = <u8 as ::veripack::VeriPack>::decode(reader)?;
                        match tag {
                            #(#decode_arms)*
                            other => ::core::result::Result::Err(::veripack::VeriPackError::InvalidUnionTag(other)),
                        }
                    }

                    fn hash_tree_root(&self) -> ::veripack::Chunk {
                        match self {
                            #(#root_arms)*
                        }
                    }
                }
            }
        }
        Data::Union(_) => {
            return syn::Error::new_spanned(name, "VeriPack does not support untagged C unions")
                .to_compile_error()
                .into();
        }
    };

    TokenStream::from(expanded)
}
